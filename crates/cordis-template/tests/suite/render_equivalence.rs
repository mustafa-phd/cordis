use crate::{collect_stream, compile, no_nonce_opts};
use cordis_template::{RenderContext, TemplateValue, render_stream, render_to_string, render_to_string_async};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

struct SplitMix64(u64);
impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }
  fn range(&mut self, lo: usize, hi: usize) -> usize {
    lo + (self.next_u64() as usize % (hi - lo))
  }
}

const STR_POOL: &[&str] =
  &["hello world", "A & B < C > D", "\"quoted\" & 'single'", "https://example.com/ok?x=1&y=2", "javascript:alert(1)", "color: red; background: url(javascript:evil)", "café 日本語"];

fn gen_template_and_props(seed: u64) -> (String, HashMap<String, TemplateValue>, RenderContext) {
  let mut rng = SplitMix64::new(seed);
  let mut src = String::from("<section class=\"root\">");
  let mut props = HashMap::new();

  let title = STR_POOL[rng.range(0, STR_POOL.len())];
  let href = STR_POOL[rng.range(0, STR_POOL.len())];
  let css = STR_POOL[rng.range(0, STR_POOL.len())];
  let show = rng.range(0, 2) == 0;
  let count = rng.range(0, 5);

  props.insert("title".into(), TemplateValue::String(title.into()));
  props.insert("href".into(), TemplateValue::String(href.into()));
  props.insert("css".into(), TemplateValue::String(css.into()));
  props.insert("show".into(), TemplateValue::Bool(show));

  let items: Vec<TemplateValue> = (0..count)
    .map(|i| {
      let mut m = BTreeMap::new();
      m.insert("name".into(), TemplateValue::String(format!("item-{i}-{}", STR_POOL[rng.range(0, 3)])));
      m.insert("active".into(), TemplateValue::Bool(rng.range(0, 2) == 0));
      TemplateValue::Map(m)
    })
    .collect();
  props.insert("items".into(), TemplateValue::List(items));

  src.push_str("<h1 title={title}>{title}</h1>");
  src.push_str("<a href={href} style={css}>link</a>");
  if rng.range(0, 2) == 0 {
    src.push_str("{#if show}<p class=\"shown\">{title}</p>{:else}<p class=\"hidden\">off</p>{/if}");
  }
  src.push_str("<ul>{#each items as it, idx}<li data-i={idx}>{it.active ? it.name : \"inactive\"}</li>{:else}<li>empty</li>{/each}</ul>");
  if rng.range(0, 2) == 0 {
    src.push_str("<Badge label={title}><span>{count}</span></Badge>");
    props.insert("count".into(), TemplateValue::Int(count as i64));
  }
  src.push_str("</section>");

  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(HashMap::from([("Badge".to_owned(), Arc::new(compile("<div class=\"badge\"><b>{label}</b><slot /></div>")))]));
  (src, props, ctx)
}

#[tokio::test]
async fn seeded_template_cross_mode_render_equivalence() {
  for seed in 0u64..50 {
    let (src, props, ctx) = gen_template_and_props(0x7E00_0000 + seed);
    let tpl = compile(&src);

    let sync_out = render_to_string(&tpl, &props, &ctx).unwrap_or_else(|e| panic!("seed={seed} sync err: {e}"));
    let async_out = render_to_string_async(&tpl, &props, &ctx).await.unwrap_or_else(|e| panic!("seed={seed} async err: {e}"));
    let stream_out = collect_stream(render_stream(&tpl, &props, &ctx).unwrap()).await;

    assert_eq!(sync_out, async_out, "seed={seed}: render_to_string vs render_to_string_async mismatch");
    assert_eq!(sync_out, stream_out, "seed={seed}: render_to_string vs render_stream mismatch");

    // Also verify equivalence against cordis-ssr prerender + resume (InOrder) when wrapped in an SSR document.
    #[cfg(not(target_arch = "wasm32"))]
    {
      use cordis_ssr::{PostponedSlots, StreamingMode, document, h, postpone, prerender_with_options, render_to_string_with_options, resume};
      use futures_util::StreamExt;

      let direct_doc = document("en", h("head").child(h("title").text("Eq")), h("body").child(cordis_ssr::raw(sync_out.clone())));
      let expected_doc = render_to_string_with_options(direct_doc, &no_nonce_opts()).await.unwrap();

      let ppr_doc = document("en", h("head").child(h("title").text("Eq")), h("body").child(postpone("tpl", h("span").text("loading"))));
      let state = prerender_with_options(ppr_doc, &no_nonce_opts()).await.unwrap();
      let async_body = async_out.clone();
      let slots = PostponedSlots::new().insert("tpl", async move { cordis_ssr::raw(async_body) });
      let mut resumed_stream = resume(&state, slots, no_nonce_opts().with_streaming_mode(StreamingMode::InOrder));
      let mut resumed_doc = String::new();
      while let Some(chunk) = resumed_stream.next().await {
        resumed_doc.push_str(&chunk.unwrap());
      }
      assert_eq!(expected_doc, resumed_doc, "seed={seed}: template SSR document vs prerender+resume mismatch");
    }
  }
}
