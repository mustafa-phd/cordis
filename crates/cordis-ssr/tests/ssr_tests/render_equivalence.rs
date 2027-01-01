#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use crate::{collect_stream_str, drain_to_string, no_nonce_opts};
use cordis_ssr::{Html, PostponedSlots, RenderOptions, StreamingMode, document, fragment, h, postpone, prerender_with_options, render_to_string_with_options, resume, style, suspense};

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

const TEXT_POOL: &[&str] = &["plain text", "A & B < C > D", "quote \"double\" and 'single'", "unicode café 日本語", "x <script>alert(1)</script> y", "line1\nline2\tindent"];

const ATTR_POOL: &[&str] = &["alpha", "a&b<c>d", "with \"quotes\" and 'apos'", "https://example.com/p?a=1&b=2", "item-42"];

const TAG_POOL: &[&str] = &["div", "section", "article", "span", "p", "ul"];

fn gen_static_tree(rng: &mut SplitMix64, depth: usize) -> Html {
  if depth == 0 || rng.range(0, 4) == 0 {
    return Html::from(TEXT_POOL[rng.range(0, TEXT_POOL.len())]);
  }
  let tag = TAG_POOL[rng.range(0, TAG_POOL.len())];
  let mut el = h(tag);
  let attr_count = rng.range(0, 3);
  for i in 0..attr_count {
    let name = match i {
      0 => "class",
      1 => "title",
      _ => "data-info",
    };
    el = el.attr(name, ATTR_POOL[rng.range(0, ATTR_POOL.len())]);
  }
  let child_count = rng.range(1, 4);
  for _ in 0..child_count {
    el = el.child(gen_static_tree(rng, depth - 1));
  }
  el
}

fn gen_tree_pair(seed: u64, with_async: bool) -> (Html, Html, Vec<(String, String)>) {
  let mut rng = SplitMix64::new(seed);
  let mut slot_specs = Vec::new();
  let mut body_sync = Vec::new();
  let mut body_ppr = Vec::new();

  let top_count = rng.range(2, 5);
  for i in 0..top_count {
    if with_async && rng.range(0, 2) == 0 {
      let key = format!("slot_{i}");
      let resolved_text = format!("resolved-{seed}-{i}: {}", TEXT_POOL[rng.range(0, TEXT_POOL.len())]);
      let fallback_text = format!("loading-{i}");
      let r1 = resolved_text.clone();
      let f1 = fallback_text.clone();
      body_sync.push(suspense(h("span").text(f1), async move { h("em").text(r1) }));
      body_ppr.push(postpone(key.clone(), h("span").text(fallback_text)));
      slot_specs.push((key, resolved_text));
    } else {
      let mut rng_copy = SplitMix64::new(rng.next_u64());
      let mut rng_copy2 = SplitMix64::new(rng_copy.0);
      body_sync.push(gen_static_tree(&mut rng_copy, 3));
      body_ppr.push(gen_static_tree(&mut rng_copy2, 3));
    }
  }

  let css = format!(".s{} {{ color: #333; }}", seed % 100);
  let make_doc = |children: Vec<Html>| document("en", h("head").child(h("title").text(format!("Doc {seed}"))).child(style(css.clone())), h("body").child(fragment(children)));
  (make_doc(body_sync), make_doc(body_ppr), slot_specs)
}

#[tokio::test]
async fn seeded_ssr_cross_mode_render_equivalence() {
  for seed in 0u64..40 {
    // 1. Static trees: render_to_string == render_stream(InOrder) == render_stream(OutOfOrder) == prerender + resume
    let (doc_a, doc_b, _) = gen_tree_pair(0x55A0_0000 + seed, false);
    let (doc_c, doc_d, _) = gen_tree_pair(0x55A0_0000 + seed, false);

    let to_str = render_to_string_with_options(doc_a, &no_nonce_opts()).await.unwrap();
    let in_order = collect_stream_str(doc_b, Some(no_nonce_opts().with_streaming_mode(StreamingMode::InOrder))).await;
    let out_of_order = collect_stream_str(doc_c, Some(no_nonce_opts().with_streaming_mode(StreamingMode::OutOfOrder))).await;
    let ppr_state = prerender_with_options(doc_d, &no_nonce_opts()).await.unwrap();
    let resumed_in_order = drain_to_string(resume(&ppr_state, PostponedSlots::new(), no_nonce_opts().with_streaming_mode(StreamingMode::InOrder))).await;

    assert_eq!(to_str, in_order, "seed={seed}: to_string vs InOrder mismatch");
    assert_eq!(to_str, out_of_order, "seed={seed}: to_string vs OutOfOrder (no suspense) mismatch");
    assert_eq!(to_str, resumed_in_order, "seed={seed}: to_string vs prerender+resume mismatch");

    // 2. Async suspense / postpone trees: render_to_string == render_stream(InOrder) == prerender + resume(InOrder)
    //    and OutOfOrder stream / resume contains all resolved slot payloads and swap markers.
    let (async_doc_1, ppr_doc, slot_specs) = gen_tree_pair(0x55A1_0000 + seed, true);
    let (async_doc_2, _, _) = gen_tree_pair(0x55A1_0000 + seed, true);
    let (async_doc_3, _, _) = gen_tree_pair(0x55A1_0000 + seed, true);

    let sync_rendered = render_to_string_with_options(async_doc_1, &no_nonce_opts()).await.unwrap();
    let stream_in_order = collect_stream_str(async_doc_2, Some(no_nonce_opts().with_streaming_mode(StreamingMode::InOrder))).await;
    let stream_ooo = collect_stream_str(async_doc_3, Some(no_nonce_opts().with_streaming_mode(StreamingMode::OutOfOrder))).await;

    let state = prerender_with_options(ppr_doc, &no_nonce_opts()).await.unwrap();
    let mut slots_in = PostponedSlots::new();
    let mut slots_ooo = PostponedSlots::new();
    for (key, text) in &slot_specs {
      let t1 = text.clone();
      let t2 = text.clone();
      slots_in = slots_in.insert(key.clone(), async move { h("em").text(t1) });
      slots_ooo = slots_ooo.insert(key.clone(), async move { h("em").text(t2) });
    }
    let resume_in_order = drain_to_string(resume(&state, slots_in, RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder))).await;
    let resume_ooo = drain_to_string(resume(&state, slots_ooo, no_nonce_opts().with_streaming_mode(StreamingMode::OutOfOrder))).await;

    assert_eq!(sync_rendered, stream_in_order, "seed={seed}: async to_string vs InOrder mismatch");
    assert_eq!(sync_rendered, resume_in_order, "seed={seed}: async to_string vs prerender+resume(InOrder) mismatch");
    if slot_specs.is_empty() {
      assert_eq!(sync_rendered, stream_ooo, "seed={seed}: empty-slot OOO stream mismatch");
      assert_eq!(sync_rendered, resume_ooo, "seed={seed}: empty-slot OOO resume mismatch");
    } else {
      for (idx, (_, text)) in slot_specs.iter().enumerate() {
        let escaped = cordis_ssr::escape_text(text);
        let needle = format!("<em>{escaped}</em>");
        assert!(stream_ooo.contains(&needle), "seed={seed} slot={idx}: missing {needle:?} in OOO stream");
        assert!(resume_ooo.contains(&needle), "seed={seed} slot={idx}: missing {needle:?} in OOO resume");
      }
      assert!(stream_ooo.contains("$cordisRC("), "seed={seed}: missing swap script in OOO stream");
      assert!(resume_ooo.contains("$cordisRC("), "seed={seed}: missing swap script in OOO resume");
    }
  }
}
