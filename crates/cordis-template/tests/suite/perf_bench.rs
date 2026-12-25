use std::collections::HashMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use cordis_template::{CompiledTemplate, RenderContext, TemplateCompiler, TemplateService, TemplateValue, VmLimits, render_stream, render_to_string, render_to_string_async};
use futures_util::StreamExt;

use crate::{compile, ctx_with_components, map, props};

fn bench_sync<F: FnMut() -> usize>(name: &str, warmup: usize, iters: usize, mut f: F) {
  for _ in 0..warmup {
    black_box(f());
  }
  let start = Instant::now();
  let mut acc = 0usize;
  for _ in 0..iters {
    acc = acc.wrapping_add(black_box(f()));
  }
  let elapsed = start.elapsed();
  print_result(name, iters, elapsed, acc);
}

fn print_result(name: &str, iters: usize, elapsed: Duration, acc: usize) {
  let ns_per_iter = elapsed.as_nanos() as f64 / iters as f64;
  let ops_per_sec = if elapsed.as_secs_f64() > 0.0 { iters as f64 / elapsed.as_secs_f64() } else { 0.0 };
  println!("BENCH {:<32} | {:>10.1} ns/op | {:>12.1} ops/s | total {:>7.2} ms | acc={}", name, ns_per_iter, ops_per_sec, elapsed.as_secs_f64() * 1000.0, acc);
}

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

  // 2. compile_complex: full template compilation (frontmatter, HTML scanner, attrs, exprs, IR)
  {
    let compiler = TemplateCompiler::new();
    let src = complex_template_source();
    bench_sync("compile_complex", 100, 3_000, || compiler.compile(src).unwrap().ops.len());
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
    bench_sync("postcard_decode_validate", 100, 5_000, || CompiledTemplate::from_postcard(&encoded).unwrap().ops.len());
  }

  println!("====================================================================\n");
}
