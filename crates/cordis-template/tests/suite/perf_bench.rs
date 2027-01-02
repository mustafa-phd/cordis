#[path = "../../../../tests/common_bench.rs"]
mod common_bench;

use std::collections::HashMap;

use common_bench::bench_sync_acc as bench_sync;
use cordis_template::{CompiledTemplate, RenderContext, TemplateCompiler, TemplateService, TemplateValue, VmLimits, render_stream, render_to_string, render_to_string_async};
use futures_util::StreamExt;

use crate::{compile, ctx_with_components, fnv_shard, map, props};

fn complex_template_source() -> &'static str {
  r#"---
import Card from "./card.cordis"
import Badge from "./badge.cordis"
const siteTitle = props.title || "Cordis"
const threshold = 50
const taxRate = 1.08
---
<!DOCTYPE html>
<html lang="en">
<head><title>{siteTitle} &mdash; Dashboard</title></head>
<body class="app-shell" data-theme="dark">
  <header id={headerId} class="top-nav">
    <a href={homeUrl} class="brand">{siteTitle}</a>
    <img srcset={heroSrcset} alt="Hero" width="1200" height="400" />
  </header>
  <main class="content">
    {#if showBanner}
      <div class="banner" data-role="notice">{bannerText}</div>
    {:else}
      <div class="banner-empty">No alerts</div>
    {/if}
    <section class="grid">
      {#each items as item, idx}
        <Card title={item.name} active={item.score >= threshold}>
          <span slot="badge"><Badge label={item.tier} /></span>
          <p class="desc">{idx + 1}. {item.summary}</p>
          <a href={item.url} class="cta">Score: {item.score * taxRate}</a>
        </Card>
      {:else}
        <p>Empty</p>
      {/each}
    </section>
  </main>
</body>
</html>"#
}

#[test]
#[ignore]
fn perf_bench_all() {
  println!("\n================ CORDIS-TEMPLATE RELEASE BENCHMARKS ================");

  // 1. vm_loop_10k: 10,000-item #each loop with field access, index math, conditional, escaped text, static HTML
  {
    let tpl = TemplateCompiler::new()
      .compile(
        r#"<table><tbody>{#each items as item, i}<tr class={item.active ? "on" : "off"}><td>{i + 1}</td><td>{item.name}</td><td>{item.score}</td><td><a href={item.url}>{item.label}</a></td></tr>{/each}</tbody></table>"#,
      )
      .unwrap();
    let items: Vec<TemplateValue> = (0..10_000)
      .map(|i| {
        TemplateValue::Map(map([
          ("active", TemplateValue::Bool(i % 2 == 0)),
          ("name", TemplateValue::String(format!("User_{i}"))),
          ("score", TemplateValue::Int(i * 7 + 3)),
          ("url", TemplateValue::String(format!("https://example.com/u/{i}"))),
          ("label", TemplateValue::String(format!("Profile #{i}"))),
        ]))
      })
      .collect();
    let p = props([("items", TemplateValue::List(items))]);
    let mut ctx = RenderContext::new();
    ctx.limits = VmLimits { max_fuel: 2_000_000, max_depth: 64, max_loop_iterations: 20_000, max_allocations: 16 * 1024 * 1024 };
    bench_sync("vm_loop_10k", 3, 25, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  // 1b. vm_loop_wide_gt32: straight-line #each loop with >32 ops in body (tests wide-body loop dispatch)
  {
    let tpl = TemplateCompiler::new()
      .compile(concat!(
        r#"<table><tbody>{#each items as item, i}"#, r#"<tr class={item.active ? "on" : "off"} data-tier={item.tier}>"#,
        r#"<td>{i + 1}</td><td>{item.f0}</td><td>{item.f1}</td><td>{item.f2}</td><td>{item.f3}</td>"#, r#"<td>{item.f4}</td><td>{item.f5}</td><td>{item.f6}</td><td>{item.f7}</td>"#,
        r#"<td>{item.f8}</td><td>{item.f9}</td><td>{item.score}</td><td>{site}</td>"#, r#"<td><a href={item.url} title={item.label}>{item.label}</a></td>"#,
        r#"<td class={item.vip ? "vip" : "std"}>{i + 100}:{item.f0}:{item.f1}:{item.f2}</td>"#, r#"</tr>{/each}</tbody></table>"#,
      ))
      .unwrap();
    assert!(tpl.op_count() > 40, "expected >32 ops in wide loop body, got {}", tpl.op_count());
    let items: Vec<TemplateValue> = (0..5_000)
      .map(|i| {
        TemplateValue::Map(map([
          ("active", TemplateValue::Bool(i % 2 == 0)),
          ("vip", TemplateValue::Bool(i % 5 == 0)),
          ("tier", TemplateValue::String("gold".into())),
          ("f0", TemplateValue::String(format!("a{i}"))),
          ("f1", TemplateValue::String(format!("b{i}"))),
          ("f2", TemplateValue::String(format!("c{i}"))),
          ("f3", TemplateValue::String(format!("d{i}"))),
          ("f4", TemplateValue::String(format!("e{i}"))),
          ("f5", TemplateValue::String(format!("f{i}"))),
          ("f6", TemplateValue::String(format!("g{i}"))),
          ("f7", TemplateValue::String(format!("h{i}"))),
          ("f8", TemplateValue::String(format!("j{i}"))),
          ("f9", TemplateValue::String(format!("k{i}"))),
          ("score", TemplateValue::Int(i * 7 + 3)),
          ("url", TemplateValue::String(format!("https://example.com/u/{i}"))),
          ("label", TemplateValue::String(format!("Profile #{i}"))),
        ]))
      })
      .collect();
    let p = props([("items", TemplateValue::List(items)), ("site", TemplateValue::String("Cordis".into()))]);
    let mut ctx = RenderContext::new();
    ctx.limits = VmLimits { max_fuel: 4_000_000, max_depth: 64, max_loop_iterations: 20_000, max_allocations: 32 * 1024 * 1024 };
    bench_sync("vm_loop_wide_gt32", 3, 25, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  // 2. compile_{small,complex,large}: full template compilation across small, medium, and large templates
  {
    let compiler = TemplateCompiler::new();
    let small_src = r#"<div class="card"><h2>{title}</h2><p>{body}</p></div>"#;
    let medium_src = complex_template_source();
    let large_src = {
      let mut s = String::from("---\nconst title = props.title || \"Report\"\nconst limit = 100\n---\n<main class=\"report\"><h1>{title}</h1>");
      for i in 0..40 {
        s.push_str(&format!(
          "<section id={{sec_{i}}} class=\"blk\"><h3>Section {i}: {{heading_{i}}}</h3>{{#if show_{i}}}<div class=\"body\">{{#each rows_{i} as row, idx}}<p class={{row.ok ? \"ok\" : \"bad\"}}>{{idx + 1}}: <a href={{row.url}}>{{row.name}}</a></p>{{/each}}</div>{{:else}}<p>Empty {i}</p>{{/if}}</section>"
        ));
      }
      s.push_str("</main>");
      s
    };
    bench_sync("compile_small", 500, 15_000, || compiler.compile(small_src).unwrap().op_count());
    bench_sync("compile_complex", 100, 3_000, || compiler.compile(medium_src).unwrap().op_count());
    bench_sync("compile_large", 10, 200, || compiler.compile(&large_src).unwrap().op_count());
  }

  // 3. render_expr_heavy: expression evaluation (arithmetic, comparisons, string concat, ternary, locals, props)
  {
    let tpl = compile(
      r#"---
const base = props.a * 3 + props.b - 7
const flag = base > 20 && props.c != 0
const label = flag ? ("hi-" + props.name) : "lo"
---
<div>{#each rows as r, idx}<span>{label}:{idx + base * 2 - (r.x + r.y) / 2}:{r.x >= r.y ? r.tag : "none"}</span>{/each}</div>"#,
    );
    let rows: Vec<TemplateValue> =
      (0..500).map(|i| TemplateValue::Map(map([("x", TemplateValue::Int(i * 3)), ("y", TemplateValue::Int(i * 2 + 10)), ("tag", TemplateValue::String(format!("t{i}")))]))).collect();
    let p = props([("a", TemplateValue::Int(14)), ("b", TemplateValue::Int(9)), ("c", TemplateValue::Int(1)), ("name", TemplateValue::String("cordis".into())), ("rows", TemplateValue::List(rows))]);
    let mut ctx = RenderContext::new();
    ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 4 * 1024 * 1024 };
    bench_sync("render_expr_heavy", 20, 400, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  // 4. render_components_slots: multi-level component calls, props, named/default slots, slot reuse
  {
    let ctx = ctx_with_components([
      ("Layout", r#"<div class="layout"><header><slot name="head" /></header><main><slot /><slot /></main></div>"#),
      ("Card", r#"<article class="card"><h3>{props.title}</h3><div class="b"><slot /></div></article>"#),
      ("Badge", r#"<em class="badge">{props.text}</em>"#),
    ]);
    let tpl = compile(r#"<Layout><span slot="head">{title}</span>{#each items as it}<Card title={it.t}><Badge text={it.b} /><span>{it.body}</span></Card>{/each}</Layout>"#);
    let items: Vec<TemplateValue> = (0..200)
      .map(|i| {
        TemplateValue::Map(map([("t", TemplateValue::String(format!("Card {i}"))), ("b", TemplateValue::String("new".into())), ("body", TemplateValue::String(format!("Body content for item {i}")))]))
      })
      .collect();
    let p = props([("title", TemplateValue::String("Portal".into())), ("items", TemplateValue::List(items))]);
    let mut ctx = ctx;
    ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 4 * 1024 * 1024 };
    bench_sync("render_components_slots", 20, 400, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  // 4b. loop_component_{single_slot,multi_slot,nested,service}: component rendering inside loops
  {
    let items: Vec<TemplateValue> = (0..500)
      .map(|i| {
        TemplateValue::Map(map([
          ("title", TemplateValue::String(format!("Item {i}"))),
          ("tier", TemplateValue::String(if i % 2 == 0 { "pro" } else { "std" }.into())),
          ("score", TemplateValue::Int(i * 3 + 1)),
          ("body", TemplateValue::String(format!("Summary for item {i}"))),
        ]))
      })
      .collect();
    let p = props([("items", TemplateValue::List(items))]);
    let limits = VmLimits { max_fuel: 2_000_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 8 * 1024 * 1024 };

    // Single-slot component in loop
    let mut single_ctx = ctx_with_components([("Card", r#"<article class="card"><h3>{props.title}</h3><div><slot /></div></article>"#)]);
    single_ctx.limits = limits;
    let single_tpl = compile(r#"<section>{#each items as it}<Card title={it.title}><p>{it.body}</p></Card>{/each}</section>"#);
    bench_sync("loop_component_single_slot", 10, 200, || render_to_string(&single_tpl, &p, &single_ctx).unwrap().len());

    // Multi-slot + multi-prop component in loop
    let mut multi_ctx = ctx_with_components([(
      "Card", r#"<article class="card" data-tier={props.tier}><h3>{props.title}</h3><aside><slot name="badge" /></aside><main><slot /></main><footer><slot name="foot" /></footer></article>"#,
    )]);
    multi_ctx.limits = limits;
    let multi_tpl = compile(
      r#"<section>{#each items as it, idx}<Card title={it.title} tier={it.tier} score={it.score}><span slot="badge">{it.tier}</span><p>{it.body}</p><small slot="foot">#{idx + 1}</small></Card>{/each}</section>"#,
    );
    bench_sync("loop_component_multi_slot", 10, 200, || render_to_string(&multi_tpl, &p, &multi_ctx).unwrap().len());

    // Nested components (Row -> Card -> Badge + Pill) in loop
    let mut nested_ctx = ctx_with_components([
      ("Row", r#"<div class="row"><Card title={props.title} tier={props.tier}><span slot="badge"><Badge label={props.tier} /></span><Pill val={props.score} /><span><slot /></span></Card></div>"#),
      ("Card", r#"<article><h4>{props.title}</h4><header><slot name="badge" /></header><div><slot /></div></article>"#),
      ("Badge", r#"<em class="b">{props.label}</em>"#),
      ("Pill", r#"<b class="p">{props.val}</b>"#),
    ]);
    nested_ctx.limits = limits;
    let nested_tpl = compile(r#"<section>{#each items as it}<Row title={it.title} tier={it.tier} score={it.score}>{it.body}</Row>{/each}</section>"#);
    bench_sync("loop_component_nested", 10, 150, || render_to_string(&nested_tpl, &p, &nested_ctx).unwrap().len());

    // TemplateService nested multi-slot components in loop
    let cfg = cordis_template::TemplateConfig { limits, ..Default::default() };
    let svc = TemplateService::with_config(cfg);
    svc.register_template("components/badge.cordis", r#"<em class="b">{props.label}</em>"#).unwrap();
    svc.register_template("components/pill.cordis", r#"<b class="p">{props.val}</b>"#).unwrap();
    svc
      .register_template(
        "components/card.cordis",
        r#"---
import Badge from "./badge.cordis"
import Pill from "./pill.cordis"
---
<article class="card"><h4>{props.title}</h4><Badge label={props.tier} /><Pill val={props.score} /><aside><slot name="badge" /></aside><div><slot /></div></article>"#,
      )
      .unwrap();
    svc
      .register_template(
        "pages/list.cordis",
        r#"---
import Card from "../components/card.cordis"
---
<section>{#each items as it, idx}<Card title={it.title} tier={it.tier} score={it.score}><span slot="badge">#{idx + 1}</span><p>{it.body}</p></Card>{/each}</section>"#,
      )
      .unwrap();
    let _ = svc.render("pages/list.cordis", &p).unwrap();
    bench_sync("loop_component_service", 10, 150, || svc.render("pages/list.cordis", &p).unwrap().html.len());
  }

  // 5. render_sanitize_attrs: dynamic URL, srcset, DomId, quoted & unquoted attrs in loop
  {
    let tpl = compile(r#"<ul>{#each links as l}<li id={l.id} data-k={l.k} class="item {l.cls}"><a href={l.href}>{l.text}</a><img srcset={l.srcset} alt={l.text} /></li>{/each}</ul>"#);
    let links: Vec<TemplateValue> = (0..500)
      .map(|i| {
        TemplateValue::Map(map([
          ("id", TemplateValue::String(format!("item-{i}"))),
          ("k", TemplateValue::String(format!("k{i}"))),
          ("cls", TemplateValue::String("primary".into())),
          ("href", TemplateValue::String(format!("https://cordis.dev/docs/{i}?q=1&v=2"))),
          ("srcset", TemplateValue::String(format!("https://cdn.cordis.dev/img/{i}.png 1x, https://cdn.cordis.dev/img/{i}@2x.png 2x"))),
          ("text", TemplateValue::String(format!("Doc <{i}> & Co"))),
        ]))
      })
      .collect();
    let p = props([("links", TemplateValue::List(links))]);
    let mut ctx = RenderContext::new();
    ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 4 * 1024 * 1024 };
    bench_sync("render_sanitize_attrs", 10, 200, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  // 6. render_stream_sync_and_async: streaming render (sync template + async slot template)
  {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let sync_tpl = compile(r#"<div class="page"><h1>{title}</h1><ul>{#each items as it}<li>{it}</li>{/each}</ul></div>"#);
    let items: Vec<TemplateValue> = (0..100).map(|i| TemplateValue::String(format!("row-{i}"))).collect();
    let p = props([("title", TemplateValue::String("Stream".into())), ("items", TemplateValue::List(items))]);
    let ctx = RenderContext::new();
    bench_sync("render_stream_sync", 50, 1_500, || {
      rt.block_on(async {
        let mut s = render_stream(&sync_tpl, &p, &ctx).unwrap();
        let mut len = 0usize;
        while let Some(chunk) = s.next().await {
          len += chunk.unwrap().len();
        }
        len
      })
    });

    let async_tpl = compile(r#"<div><h1>{title}</h1><slot name="feed">loading</slot></div>"#);
    let async_ctx = RenderContext::new().with_async_slot("feed", || async { Ok("<p>ready</p>".to_owned()) });
    bench_sync("render_to_string_async_slot", 50, 1_500, || rt.block_on(async { render_to_string_async(&async_tpl, &p, &async_ctx).await.unwrap().len() }));
  }

  // 7. cache_hot_hit: TemplateService::render hot cache hit path
  {
    let svc = TemplateService::new();
    svc.register_template("components/badge.cordis", r#"<span class="b">{props.label}</span>"#).unwrap();
    svc
      .register_template(
        "pages/index.cordis", r#"---
import Badge from "../components/badge.cordis"
---
<main><h1>{title}</h1><Badge label={badge} /></main>"#,
      )
      .unwrap();
    let p = props([("title", TemplateValue::String("Home".into())), ("badge", TemplateValue::String("v2".into()))]);
    // Warm up cache
    let _ = svc.render("pages/index.cordis", &p).unwrap();
    bench_sync("cache_hot_hit", 500, 30_000, || svc.render("pages/index.cordis", &p).unwrap().html.len());
  }

  // 8. cache_cold_resolve_and_reload: cold graph resolution + reload_source delta-patch
  {
    let svc = TemplateService::new();
    for i in 0..20 {
      svc.register_template(format!("components/c{i}.cordis"), &format!(r#"<span>c{i}:{{props.v}}</span>"#)).unwrap();
    }
    svc
      .register_template(
        "pages/dash.cordis",
        r#"---
import C0 from "../components/c0.cordis"
import C1 from "../components/c1.cordis"
import C2 from "../components/c2.cordis"
---
<div><C0 v="a" /><C1 v="b" /><C2 v="c" /></div>"#,
      )
      .unwrap();
    let p = HashMap::new();
    let mut toggle = false;
    bench_sync("cache_update_and_resolve", 20, 500, || {
      toggle = !toggle;
      let src = if toggle { r#"<span>c0-a:{props.v}</span>"# } else { r#"<span>c0-b:{props.v}</span>"# };
      let _ = svc.register_template("components/c0.cordis", src).unwrap();
      svc.render("pages/dash.cordis", &p).unwrap().html.len()
    });
  }

  // 8b. cache_cold_warmup_1024 & cache_hmr_reload_1024: 1024-template cold warmup and single-file HMR invalidation
  {
    let paths: Vec<String> = (0..1024).map(|i| format!("pages/p{i}.cordis")).collect();
    let sources: Vec<String> = (0..1024).map(|i| format!("<section><h1>Page {i}</h1><p>{{title}}</p></section>")).collect();
    let p = props([("title", TemplateValue::String("Hello".into()))]);

    bench_sync("cache_cold_warmup_1024", 1, 5, || {
      let svc = TemplateService::new();
      for (path, src) in paths.iter().zip(&sources) {
        svc.register_template(path, src).unwrap();
      }
      let mut total = 0usize;
      for path in &paths {
        total += svc.render(path, &p).unwrap().html.len();
      }
      total
    });

    let svc = TemplateService::new();
    for (path, src) in paths.iter().zip(&sources) {
      svc.register_template(path, src).unwrap();
      let _ = svc.render(path, &p).unwrap();
    }
    let _ = svc.render_context().unwrap();
    let mut toggle = false;
    bench_sync("cache_hmr_reload_1024", 20, 500, || {
      toggle = !toggle;
      let src = if toggle { "<section><h1>Page 0a</h1><p>{title}</p></section>" } else { "<section><h1>Page 0b</h1><p>{title}</p></section>" };
      svc.register_template("pages/p0.cordis", src).unwrap();
      svc.render("pages/p0.cordis", &p).unwrap().html.len()
    });
  }

  // 9. postcard_roundtrip: to_postcard + from_postcard validation
  {
    let tpl = TemplateCompiler::new().compile(complex_template_source()).unwrap();
    let encoded = tpl.to_postcard().unwrap();
    bench_sync("postcard_decode_validate", 100, 5_000, || CompiledTemplate::from_postcard(&encoded).unwrap().op_count());
  }

  // 10. render_frontmatter_bindings: O(N) frontmatter evaluation scaling (>16 slots)
  for (label, count) in [("render_frontmatter_64", 64usize), ("render_frontmatter_256", 256usize)] {
    let mut src = String::from("---\nconst v0 = props.seed\n");
    for i in 1..count {
      src.push_str(&format!("const v{i} = v{} + 1\n", i - 1));
    }
    src.push_str(&format!("---\n<span>{{v{}}}</span>", count - 1));
    let tpl = compile(&src);
    let p = props([("seed", TemplateValue::Int(1))]);
    let mut ctx = RenderContext::new();
    ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 4 * 1024 * 1024 };
    bench_sync(label, 50, 2_000, || render_to_string(&tpl, &p, &ctx).unwrap().len());
  }

  println!("====================================================================\n");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore]
fn perf_bench_watcher_and_resolved_cache() {
  use cordis_fs::WatchEventKind;
  use cordis_template::{TemplateCache, TemplateConfig};
  use std::sync::{
    Arc, Barrier, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
  };
  use std::time::{Duration, Instant};

  fn p50_us(samples: &mut [u128]) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2] as f64 / 1000.0
  }

  println!("\n========== WATCHER & RESOLVED CACHE RELEASE BENCHMARKS ==========");

  // 1. Watcher hot-reload latency at T=100 and T=5,000
  for &total in &[100usize, 5_000usize] {
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    {
      let mut c = cache.write().unwrap();
      c.set_max_artifacts(total + 100);
      for i in 0..total {
        let dir = i / 10;
        c.compile_and_insert(format!("/root/dir_{dir}/t_{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
      }
    }
    let harness = crate::MemWatcherHarness::new("mem:///root", Arc::clone(&cache));

    let mut non_tpl = Vec::with_capacity(200);
    for _ in 0..20 {
      harness.emit("mem:///root/assets/app.css", WatchEventKind::Any);
    }
    for _ in 0..200 {
      let t0 = Instant::now();
      harness.emit("mem:///root/assets/app.css", WatchEventKind::Any);
      non_tpl.push(t0.elapsed().as_nanos());
    }

    let mut any_tpl = Vec::with_capacity(200);
    for _ in 0..200 {
      cache.write().unwrap().compile_and_insert("/root/dir_0/t_0.cordis", "<p>0</p>").unwrap();
      let t0 = Instant::now();
      harness.emit("mem:///root/dir_0/t_0.cordis", WatchEventKind::Any);
      any_tpl.push(t0.elapsed().as_nanos());
    }

    let mut rm_dir = Vec::with_capacity(100);
    for _ in 0..100 {
      {
        let mut c = cache.write().unwrap();
        for i in 10..20 {
          c.compile_and_insert(format!("/root/dir_1/t_{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
        }
      }
      let t0 = Instant::now();
      harness.emit("mem:///root/dir_1", WatchEventKind::RemoveDir);
      rm_dir.push(t0.elapsed().as_nanos());
    }
    let _ = harness.take_events();
    println!("T={total:5} | Any(non-tpl) p50: {:8.2} us | Any(.cordis) p50: {:8.2} us | RemoveDir(K=10) p50: {:8.2} us", p50_us(&mut non_tpl), p50_us(&mut any_tpl), p50_us(&mut rm_dir));
  }

  // 2. Concurrent reader throughput & max stall at T=5,000 under Any(.cordis) bursts
  {
    let total = 5_000usize;
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    {
      let mut c = cache.write().unwrap();
      c.set_max_artifacts(total + 100);
      for i in 0..total {
        let dir = i / 10;
        c.compile_and_insert(format!("/root/dir_{dir}/t_{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
      }
    }
    let harness = crate::MemWatcherHarness::new("mem:///root", Arc::clone(&cache));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(5));
    let total_reads = Arc::new(AtomicU64::new(0));
    let max_stall_ns = Arc::new(AtomicU64::new(0));
    let readers: Vec<_> = (0..4)
      .map(|tid| {
        let (c, st, b, reads, stall) = (Arc::clone(&cache), Arc::clone(&stop), Arc::clone(&start), Arc::clone(&total_reads), Arc::clone(&max_stall_ns));
        std::thread::spawn(move || {
          let target = format!("/root/dir_{}/t_{}.cordis", 10 + tid, (10 + tid) * 10);
          b.wait();
          let mut local_reads = 0u64;
          let mut local_max = 0u64;
          while !st.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let hit = c.read().unwrap().get_by_path(&target).is_some();
            let dt = t0.elapsed().as_nanos() as u64;
            if dt > local_max {
              local_max = dt;
            }
            if hit {
              local_reads += 1;
            }
          }
          reads.fetch_add(local_reads, Ordering::Relaxed);
          stall.fetch_max(local_max, Ordering::Relaxed);
        })
      })
      .collect();
    start.wait();
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut events = 0u64;
    while Instant::now() < deadline {
      harness.emit("mem:///root/dir_0/t_0.cordis", WatchEventKind::Any);
      events += 1;
      if events.is_multiple_of(32) {
        let _ = harness.take_events();
      }
    }
    stop.store(true, Ordering::Release);
    for r in readers {
      r.join().unwrap();
    }
    let reads = total_reads.load(Ordering::Relaxed);
    let stall_ms = max_stall_ns.load(Ordering::Relaxed) as f64 / 1_000_000.0;
    println!("Concurrent T=5000 (500ms, {events} Any(.cordis) events) | reads: {reads} | max reader stall: {stall_ms:.3} ms");
  }

  // 3. Unrelated ResolvedCache insert drop rate under concurrent single-template invalidations
  {
    let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_artifacts: 4096, ..Default::default() }));
    let churn_path = "churn/target.cordis";
    let churn_shard = fnv_shard(churn_path);
    svc.register_template(churn_path, "<p>c0</p>").unwrap();
    for k in 0..8 {
      svc.register_template(format!("pages/leaf_{k}.cordis"), &format!("<span>leaf{k}</span>")).unwrap();
    }
    let page_src: String = (0..8).map(|k| format!("import L{k} from './leaf_{k}.cordis';\n")).collect::<String>();
    let page_tpl = format!("---\n{page_src}---\n<div><L0 /><L1 /><L2 /><L3 /><L4 /><L5 /><L6 /><L7 /></div>");
    let mut cross_paths = Vec::with_capacity(1_600);
    let mut idx = 0usize;
    while cross_paths.len() < 1_600 {
      let p = format!("pages/p_{idx}.cordis");
      idx += 1;
      if fnv_shard(&p) != churn_shard {
        svc.register_template(&p, &page_tpl).unwrap();
        cross_paths.push(p);
      }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(5));
    let (s_bg, st_bg, b_bg) = (Arc::clone(&svc), Arc::clone(&stop), Arc::clone(&start));
    let invalidator = std::thread::spawn(move || {
      let cache = s_bg.cache();
      b_bg.wait();
      let mut n = 1u64;
      while !st_bg.load(Ordering::Relaxed) {
        let mut g = cache.write().unwrap();
        let _ = g.compile_and_insert(churn_path, &format!("<p>c{n}</p>"));
        drop(g);
        n += 1;
      }
      n
    });
    let dropped = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..4)
      .map(|wid| {
        let (s, b, d) = (Arc::clone(&svc), Arc::clone(&start), Arc::clone(&dropped));
        let chunk: Vec<String> = cross_paths[wid * 400..(wid + 1) * 400].to_vec();
        std::thread::spawn(move || {
          b.wait();
          let mut local_drops = 0u64;
          for p in &chunk {
            let c1 = s.render_context_for(p).unwrap();
            let c2 = s.render_context_for(p).unwrap();
            if !Arc::ptr_eq(&c1.components, &c2.components) {
              local_drops += 1;
            }
          }
          d.fetch_add(local_drops, Ordering::Relaxed);
        })
      })
      .collect();
    for w in workers {
      w.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    let inv_count = invalidator.join().unwrap();
    let drop_count = dropped.load(Ordering::Relaxed);
    let pct = (drop_count as f64 / cross_paths.len() as f64) * 100.0;
    println!("Cross-shard ResolvedCache drops ({inv_count} concurrent invalidations): {drop_count}/{} ({pct:.2}%)", cross_paths.len());
  }

  println!("=================================================================\n");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[test]
#[ignore]
fn perf_bench_mounted_routes() {
  use cordis_core::Context;
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_ssr::{AbortController, RenderOptions};
  use cordis_template::{TemplateConfig, VmLimits, mount_template_route, mount_template_stream_route};
  use futures_util::StreamExt;
  use std::sync::Arc;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let base_limits = VmLimits { max_fuel: 2_000_000, max_depth: 64, max_loop_iterations: 20_000, max_allocations: 8 * 1024 * 1024 };
  let (ctx, server) = rt.block_on(async {
    let ctx = Context::new();
    let cfg = TemplateConfig { limits: base_limits, ..Default::default() };
    let svc = Arc::new(TemplateService::with_config(cfg));
    svc.register_template("pages/simple.cordis", "<article><h1>{title}</h1><p>{body}</p></article>").unwrap();
    svc.register_template("pages/small_loop.cordis", "<ul>{#each items as x}<li>{x}</li>{/each}</ul>").unwrap();
    svc.register_template("pages/large_loop.cordis", "<ul>{#each items as x}<li>{x}</li>{/each}</ul>").unwrap();
    let simple_p = props([("title", "Home".into()), ("body", "Fast".into())]);
    let small_p = props([("items", TemplateValue::List((0..20).map(TemplateValue::Int).collect()))]);
    let large_p = props([("items", TemplateValue::List((0..500).map(TemplateValue::Int).collect()))]);
    let _ = svc.render("pages/simple.cordis", &simple_p).unwrap();
    let _ = svc.render("pages/small_loop.cordis", &small_p).unwrap();
    let _ = svc.render("pages/large_loop.cordis", &large_p).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    ctx.provide(Arc::clone(&svc)).unwrap();
    let (sp, sm, lg) = (Arc::new(simple_p), Arc::new(small_p), Arc::new(large_p));
    let sp_stream = Arc::clone(&sp);
    mount_template_route(&ctx, "/simple", "pages/simple.cordis", move |_| (*sp).clone()).unwrap();
    mount_template_route(&ctx, "/small-loop", "pages/small_loop.cordis", move |_| (*sm).clone()).unwrap();
    mount_template_route(&ctx, "/large-loop", "pages/large_loop.cordis", move |_| (*lg).clone()).unwrap();
    mount_template_stream_route(&ctx, "/stream-simple", "pages/simple.cordis", move |_| (*sp_stream).clone()).unwrap();
    (ctx, server)
  });

  let (ctx_boot, server_boot) = rt.block_on(async {
    let ctx = Context::new();
    let cfg = TemplateConfig { limits: base_limits, render_options: RenderOptions::default().with_bootstrap_scripts(["/app.js"]).with_emit_link_headers(true), ..Default::default() };
    let svc = Arc::new(TemplateService::with_config(cfg));
    svc.register_template("pages/boot.cordis", "<!doctype html><html><head></head><body><h1>{title}</h1></body></html>").unwrap();
    let p = Arc::new(props([("title", "Boot".into())]));
    let _ = svc.render("pages/boot.cordis", &p).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    ctx.provide(svc).unwrap();
    mount_template_route(&ctx, "/boot", "pages/boot.cordis", move |_| (*p).clone()).unwrap();
    (ctx, server)
  });

  let ac = AbortController::new();
  let (ctx_abort, server_abort) = rt.block_on(async {
    let ctx = Context::new();
    let cfg = TemplateConfig { limits: base_limits, render_options: RenderOptions::default().with_abort_signal(ac.signal()), ..Default::default() };
    let svc = Arc::new(TemplateService::with_config(cfg));
    svc.register_template("pages/abort.cordis", "<article><h1>{title}</h1><p>{body}</p></article>").unwrap();
    let p = Arc::new(props([("title", "Home".into()), ("body", "Fast".into())]));
    let _ = svc.render("pages/abort.cordis", &p).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    ctx.provide(svc).unwrap();
    mount_template_route(&ctx, "/abort", "pages/abort.cordis", move |_| (*p).clone()).unwrap();
    (ctx, server)
  });

  println!("\n========== MOUNTED HTTP ROUTE RELEASE BENCHMARKS ==========");
  let inject = |srv: &Server, path: &'static str| {
    rt.block_on(async {
      let req = Request::new("GET", path, Headers::new(), None, BodyLimit::default());
      let resp = srv.inject(req).await;
      assert_eq!(resp.status, 200);
      match resp.body {
        FinalizedBody::Bytes(b) => b.len(),
        FinalizedBody::NativeStream { stream: mut s, .. } => {
          let mut n = 0usize;
          while let Some(chunk) = s.next().await {
            n += chunk.unwrap().len();
          }
          n
        }
        _ => 0,
      }
    })
  };
  bench_sync("mount_http_simple", 100, 3_000, || inject(&server, "/simple"));
  bench_sync("mount_http_small_loop_20", 100, 3_000, || inject(&server, "/small-loop"));
  bench_sync("mount_http_large_loop_500", 20, 400, || inject(&server, "/large-loop"));
  bench_sync("mount_http_bootstrap", 100, 3_000, || inject(&server_boot, "/boot"));
  bench_sync("mount_http_abort_signal", 100, 3_000, || inject(&server_abort, "/abort"));
  bench_sync("mount_http_stream_simple", 100, 1_500, || inject(&server, "/stream-simple"));
  println!("===========================================================\n");
  rt.block_on(async {
    ctx.fiber().dispose().await.unwrap();
    ctx_boot.fiber().dispose().await.unwrap();
    ctx_abort.fiber().dispose().await.unwrap();
  });
}
