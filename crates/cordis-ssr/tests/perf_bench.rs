#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::hint::black_box;

use cordis_ssr::{
  __internal::{decode_entities, find_closing_brace, scan_tag_open_with},
  AbortController, ClientDirective, FragmentBody, FragmentResponse, HeadElement, Html, HtmlNode, IntoHtml, NoncePolicy, PageInfo, RenderHead, RenderOptions, StreamingMode, blocking, body_attrs,
  charset, document, escape_script_json, escape_style, fragment, h, head, html_attrs, island, meta, prepare_stream_with_options, raw, render_head_elements, render_stream_with_options,
  render_to_string, render_to_string_with_options, suspense, title, visit_sanitized_srcset_attr, write_escaped_attr, write_escaped_text,
};
use futures_util::StreamExt;

fn bench(name: &str, iters: u32, f: impl FnMut()) {
  let _ = common_bench::bench_width(name, 38, iters, f);
}

fn make_small_page() -> Html {
  let cards: Vec<Html> = (0..5)
    .map(|i| {
      h("article")
        .attr("class", "card shadow-sm")
        .attr("id", format!("card-{i}"))
        .child(h("h2").text(format!("Article Title #{i} & Summary")))
        .child(h("p").text("Server-side rendered content with clean text and <escaped> markers."))
        .child(h("a").attr("href", format!("https://example.com/posts/{i}?ref=home")).text("Read more"))
    })
    .collect();
  document(
    "en",
    h("head").child(charset("utf-8")).child(title("Cordis SSR Benchmark")).child(meta("description", "High-throughput streaming SSR benchmark")),
    h("body")
      .attr("class", "theme-light")
      .child(h("header").child(h("nav").child(h("a").attr("href", "/").text("Home")).child(h("a").attr("href", "/docs").text("Docs"))))
      .child(h("main").children(cards)),
  )
}

fn make_large_table_page() -> Html {
  let rows: Vec<Html> = (0..200)
    .map(|i| {
      h("tr")
        .attr("class", if i % 2 == 0 { "row-even" } else { "row-odd" })
        .attr("data-row", format!("{i}"))
        .child(h("td").text(format!("USR-{i:04}")))
        .child(h("td").text("Alice & Bob <team@example.com>"))
        .child(h("td").child(h("a").attr("href", format!("https://example.com/users/{i}")).attr("title", "View \"profile\" details").text("Profile")))
        .child(h("td").text("Active / Verified Member"))
        .child(h("td").attr("class", "num").text(format!("{}.00", i * 17 + 42)))
    })
    .collect();
  document(
    "en",
    h("head").child(charset("utf-8")).child(title("User Directory")).child(h("link").attr("rel", "stylesheet").attr("href", "/assets/app.css")),
    h("body").child(h("main").child(h("table").attr("class", "data-grid").child(h("tbody").children(rows)))),
  )
}

fn make_islands_page() -> Html {
  let props: Vec<u8> = (0u8..96).collect();
  let islands: Vec<Html> = (0..20)
    .map(|i| {
      let dir = match i % 4 {
        0 => Some(ClientDirective::Load),
        1 => Some(ClientDirective::Idle(Some(500))),
        2 => Some(ClientDirective::Visible(Some("200px".into()))),
        _ => Some(ClientDirective::Media("(min-width: 768px)".into())),
      };
      island(format!("Widget{i}"), props.clone(), dir, h("div").attr("class", "island-inner").text(format!("Hydrated widget #{i}"))).module_url(format!("/assets/widget-{i}.js"))
    })
    .collect();
  document("en", h("head").child(charset("utf-8")).child(title("Islands")), h("body").children(islands))
}

fn make_hoisting_page(render_head: &RenderHead, info: &PageInfo) -> Html {
  let body = h("body")
    .attr("class", "app-shell")
    .child(html_attrs().attr("data-theme", "dark").attr("class", "js-enabled"))
    .child(body_attrs().attr("class", "hydrated").attr("data-route", "/dashboard"))
    .child(head([
      h("link").attr("rel", "stylesheet").attr("href", "/assets/dashboard.css"),
      h("link").attr("rel", "modulepreload").attr("href", "/assets/entry.js"),
      h("link").attr("rel", "preload").attr("href", "/assets/font.woff2").attr("as", "font").attr("crossorigin", "anonymous"),
      meta("description", "Dashboard overview"),
      meta("og:title", "Cordis Dashboard"),
    ]))
    .child(h("main").children((0..20).map(|i| h("section").attr("class", "panel").child(h("p").text(format!("Panel content item #{i}"))))));
  render_head.document("en", info, body)
}

fn make_suspense_page(count: usize, raw_chunk: &'static str) -> Html {
  let slots: Vec<Html> = (0..count)
    .map(|i| {
      suspense(h("div").attr("class", "skeleton").text("Loading..."), async move {
        if raw_chunk.is_empty() {
          h("section").attr("class", "resolved-slot").child(h("h3").text(format!("Slot #{i}"))).child(h("p").text("Async content resolved with <safe> escaping & entities."))
        } else {
          raw(raw_chunk)
        }
      })
    })
    .collect();
  document(
    "en",
    h("head").child(charset("utf-8")).child(title("Streaming SSR")).child(h("link").attr("rel", "stylesheet").attr("href", "/assets/stream.css")),
    h("body").child(h("main").children(slots)),
  )
}

fn make_fragment_response() -> FragmentResponse {
  let nodes: Vec<HtmlNode> = (0..50)
    .map(|i| {
      HtmlNode::element("div")
        .attr("class", "frag-item")
        .attr("id", format!("item-{i}"))
        .attr("data-index", format!("{i}"))
        .child(HtmlNode::element("a").attr("href", format!("https://example.com/item/{i}")).child(format!("Item #{i}")))
        .child(HtmlNode::element("span").attr("class", "badge").child("verified"))
    })
    .collect();
  let head = vec![
    HeadElement::Charset("utf-8".into()),
    HeadElement::Meta { name: "description".into(), content: "Fragment description".into() },
    HeadElement::PropertyMeta { property: "og:title".into(), content: "Fragment OG".into() },
    HeadElement::HttpEquiv { http_equiv: "content-language".into(), content: "en".into() },
    HeadElement::Link { rel: "canonical".into(), href: "https://example.com/page".into() },
    HeadElement::Preload { href: "/assets/frag.css".into(), as_type: "style".into(), crossorigin: None },
    HeadElement::Preload { href: "/assets/frag.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) },
    HeadElement::Style(".frag-item { display: flex; gap: 8px; color: #222; background: #fff; padding: 12px 16px; border-radius: 6px; }".into()),
  ];
  FragmentResponse { slot_id: 1, head, body: FragmentBody::Nodes(nodes) }
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");

  // 1-3: HTML text escaping
  let clean_256 = "The quick brown fox jumps over the lazy dog 0123456789. ".repeat(4) + "Server-side rendering throughput!";
  let clean_short_24 = "Hello, Cordis SSR world!";
  let dirty_256 = "Hello <world> & friends > all; a < b & c > d; <div class=x> &copy; ".repeat(4);
  let mut buf = String::with_capacity(1024);

  bench("escape_text_clean_256", 500_000, || {
    buf.clear();
    write_escaped_text(black_box(&clean_256), &mut buf);
    black_box(buf.len());
  });
  bench("escape_text_clean_short_24", 1_000_000, || {
    buf.clear();
    write_escaped_text(black_box(clean_short_24), &mut buf);
    black_box(buf.len());
  });
  bench("escape_text_dirty_256", 200_000, || {
    buf.clear();
    write_escaped_text(black_box(&dirty_256), &mut buf);
    black_box(buf.len());
  });

  // 4-5: HTML attribute escaping
  let attr_clean_64 = "https://cdn.example.com/assets/v2/bundles/app.min.abcdef0123.js";
  let attr_dirty_128 = "Click \"here\" & <check> 'options' > default; value=\"foo\" & bar='baz' <x> ".repeat(2);
  bench("escape_attr_clean_64", 1_000_000, || {
    buf.clear();
    write_escaped_attr(black_box(attr_clean_64), &mut buf);
    black_box(buf.len());
  });
  bench("escape_attr_dirty_128", 200_000, || {
    buf.clear();
    write_escaped_attr(black_box(&attr_dirty_128), &mut buf);
    black_box(buf.len());
  });

  // 6-8: Script JSON & style escaping
  let json_clean_512 = r#"{"user":{"id":12345,"name":"Alice Smith","roles":["admin","editor"],"active":true,"prefs":{"theme":"dark","lang":"en-US"}}}"#.repeat(4);
  let json_dirty_512 = "{\"html\":\"<script>alert(1)</script> & <b>hi</b>\",\"sep\":\"a\u{2028}b\",\"gt\":\"x>y\",\"ok\":1234567890}".repeat(5);
  let style_clean_512 = ".card { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; color: #111; background: #fafafa; border: 1px solid #ddd; } ".repeat(4);

  bench("escape_script_json_clean_512", 500_000, || {
    black_box(escape_script_json(black_box(&json_clean_512)));
  });
  bench("escape_script_json_dirty_512", 100_000, || {
    black_box(escape_script_json(black_box(&json_dirty_512)));
  });
  bench("escape_style_clean_512", 500_000, || {
    black_box(escape_style(black_box(&style_clean_512)));
  });

  // 9-12: Entity decoding, tag scanning, brace matching, srcset sanitization
  let entities_dirty = "Tom &amp; Jerry &lt;show&gt; &#x27;classic&#39; &quot;1940&quot; &amp; &#65;BC &lt;end&gt; &sol; &colon; &amp; more text here";
  bench("decode_entities_dirty_128", 200_000, || {
    black_box(decode_entities(black_box(entities_dirty)));
  });

  let tag_open = r#" class="btn btn-primary" id="submit-btn" data-action="save" aria-label="Save changes" href="https://example.com/save" disabled>Save</button>"#;
  bench("scan_tag_open_attrs", 500_000, || {
    black_box(scan_tag_open_with(black_box(tag_open), None).ok());
  });

  let nested_braces = r#"const obj = { a: "hello } world", b: { c: 'nested } quote', d: [1, 2, { e: 3 }] } }; return obj; } trailing"#;
  bench("find_closing_brace_nested", 500_000, || {
    black_box(find_closing_brace(black_box(nested_braces)));
  });

  let srcset_clean = "https://cdn.example.com/img-320.webp 320w, https://cdn.example.com/img-640.webp 640w, https://cdn.example.com/img-1280.webp 1280w, https://cdn.example.com/img-1920.webp 1920w";
  bench("sanitize_srcset_4_entries", 500_000, || {
    let mut total = 0usize;
    let _ = visit_sanitized_srcset_attr::<()>(black_box(srcset_clean), |seg| {
      total += seg.len();
      Ok(())
    });
    black_box(total);
  });

  // 13-16: Sync SSR rendering
  bench("render_sync_page_small", 50_000, || {
    let page = make_small_page();
    let html = rt.block_on(render_to_string(page));
    black_box(html.len());
  });

  bench("render_sync_page_large_200_rows", 2_000, || {
    let page = make_large_table_page();
    let html = rt.block_on(render_to_string(page));
    black_box(html.len());
  });

  bench("render_sync_islands_20", 10_000, || {
    let page = make_islands_page();
    let html = rt.block_on(render_to_string(page));
    black_box(html.len());
  });

  let mut rh = RenderHead::new();
  rh.register_fn(|info| {
    vec![
      h("link").attr("rel", "canonical").attr("href", format!("https://example.com{}", info.path)),
      h("link").attr("rel", "stylesheet").attr("href", "/assets/base.css"),
      meta("robots", "index,follow"),
    ]
  });
  let page_info = PageInfo::new("/dashboard", "Cordis Dashboard");
  let base_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);

  bench("render_sync_head_hoisting_links", 10_000, || {
    let opts = base_opts.clone();
    let page = make_hoisting_page(&rh, &page_info);
    let html = rt.block_on(render_to_string_with_options(page, &opts)).expect("render");
    black_box(html.len());
  });

  // 17-19: Streaming SSR rendering (OOO & InOrder & raw template scan)
  let ooo_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_streaming_mode(StreamingMode::OutOfOrder);
  bench("render_stream_ooo_16_suspense", 5_000, || {
    let page = make_suspense_page(16, "");
    let opts = ooo_opts.clone();
    let total = rt.block_on(async move {
      let mut s = render_stream_with_options(page, opts);
      let mut n = 0usize;
      while let Some(chunk) = s.next().await {
        n += chunk.expect("chunk").len();
      }
      n
    });
    black_box(total);
  });

  let io_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_streaming_mode(StreamingMode::InOrder);
  bench("render_stream_in_order_16_suspense", 5_000, || {
    let page = make_suspense_page(16, "");
    let opts = io_opts.clone();
    let total = rt.block_on(async move {
      let mut s = render_stream_with_options(page, opts);
      let mut n = 0usize;
      while let Some(chunk) = s.next().await {
        n += chunk.expect("chunk").len();
      }
      n
    });
    black_box(total);
  });

  const RAW_SLOT_HTML: &str = r#"<div class="card"><header><h3>Title</h3></header><p class="body">Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.</p><ul><li>One</li><li>Two</li><li>Three</li><li>Four</li></ul><footer><a href="/more">Read more</a></footer></div>"#;
  bench("render_stream_ooo_raw_template_scan", 5_000, || {
    let page = make_suspense_page(16, RAW_SLOT_HTML);
    let opts = ooo_opts.clone();
    let total = rt.block_on(async move {
      let mut s = render_stream_with_options(page, opts);
      let mut n = 0usize;
      while let Some(chunk) = s.next().await {
        n += chunk.expect("chunk").len();
      }
      n
    });
    black_box(total);
  });

  // 20: FragmentResponse conversion + HeadElement rendering
  let frag_template = make_fragment_response();
  bench("fragment_nodes_into_html_and_head", 10_000, || {
    let resp = frag_template.clone();
    let head_html = render_head_elements(&resp.head);
    let html = resp.into_html().expect("into_html");
    black_box((head_html.len(), matches!(html, Html::Fragment(_))));
  });

  // 21: 500 KiB full-document streaming TTFB (head hoisting + root attrs + 500 KiB body)
  let payload_500k: &'static str = Box::leak(
    "<article class=\"feed-card\"><header><h3>Breaking Story &amp; Update</h3></header><p>Streaming server-side rendering payload with realistic HTML markup for 500 KiB TTFB.</p><a href=\"/story\">Read more</a></article>"
      .repeat(2400)
      .into_boxed_str(),
  );
  let make_500k_doc = || {
    document(
      "en",
      h("head").child(charset("utf-8")).child(title("500 KiB Streaming TTFB")).child(h("link").attr("rel", "stylesheet").attr("href", "/assets/app.css")),
      h("body")
        .attr("class", "app-shell")
        .child(html_attrs().attr("data-theme", "dark").attr("class", "js-enabled"))
        .child(body_attrs().attr("class", "hydrated").attr("data-route", "/feed"))
        .child(head([meta("description", "500 KiB streaming document"), h("link").attr("rel", "modulepreload").attr("href", "/assets/entry.js")]))
        .child(h("main").child(raw(payload_500k)))
        .child(suspense(h("div").text("Loading footer..."), async { h("footer").text("Footer") })),
    )
  };
  bench("stream_ttfb_500k_full_doc", 2_000, || {
    let page = make_500k_doc();
    let opts = ooo_opts.clone();
    let first_len = rt.block_on(async move {
      let mut s = render_stream_with_options(page, opts);
      s.next().await.expect("first chunk").expect("ok").len()
    });
    black_box(first_len);
  });

  // 22: 250 KiB blocking suspense (prepare_stream_with_options)
  let make_250k_blocking_doc = || {
    let rows: Vec<Html> = (0..1000)
      .map(|_| {
        h("div")
          .attr("class", "row-item")
          .child(h("span").attr("class", "label").text("Item Label"))
          .child(h("p").text("Blocking suspense document body content with multiple nested elements and <safe> text escaping."))
          .child(h("a").attr("href", "https://example.com/items/view").text("Inspect"))
      })
      .collect();
    document(
      "en",
      h("head").child(charset("utf-8")).child(title("250 KiB Blocking Suspense")).child(h("link").attr("rel", "stylesheet").attr("href", "/assets/app.css")),
      h("body")
        .attr("class", "app-shell")
        .child(blocking(async { h("section").attr("class", "hero").child(h("h1").text("Critical Blocking Header")) }))
        .child(h("main").children(rows))
        .child(blocking(async { h("aside").child(h("p").text("Critical Blocking Summary")) })),
    )
  };
  bench("blocking_suspense_250k_prepare", 1_000, || {
    let page = make_250k_blocking_doc();
    let opts = ooo_opts.clone();
    let total = rt.block_on(async move {
      let prepared = prepare_stream_with_options(page, opts).await.expect("prepare");
      let mut s = prepared.into_stream();
      let mut n = 0usize;
      while let Some(chunk) = s.next().await {
        n += chunk.expect("chunk").len();
      }
      n
    });
    black_box(total);
  });

  // 23: Out-of-order suspense slots with nested <template> boundaries
  let make_ooo_nested_tmpl_page = || {
    let slots: Vec<Html> = (0..32)
      .map(|_| {
        suspense(h("div").attr("class", "skeleton").text("Loading..."), async move {
          h("section")
            .attr("class", "slot-card")
            .child(h("h3").text("Slot Title"))
            .child(h("template").attr("data-slot", "s").child(h("div").attr("class", "tpl-inner").child(h("p").text("Nested template content <safe> & valid"))))
            .child(h("svg").attr("viewBox", "0 0 16 16").child(h("path").attr("d", "M0 0h16v16H0z")))
        })
      })
      .collect();
    document("en", h("head").child(charset("utf-8")).child(title("OOO Nested Templates")), h("body").child(h("main").children(slots)))
  };
  bench("stream_ooo_32_nested_templates", 3_000, || {
    let page = make_ooo_nested_tmpl_page();
    let opts = ooo_opts.clone();
    let total = rt.block_on(async move {
      let mut s = render_stream_with_options(page, opts);
      let mut n = 0usize;
      while let Some(chunk) = s.next().await {
        n += chunk.expect("chunk").len();
      }
      n
    });
    black_box(total);
  });

  // 24: Non-empty buffer HTML escaping (text + attr)
  bench("escape_attr_dirty_nonempty_128", 200_000, || {
    buf.clear();
    buf.push_str("<div class=\"card\" data-x=\"");
    write_escaped_attr(black_box(&attr_dirty_128), &mut buf);
    black_box(buf.len());
  });
}

fn make_sized_body_nodes(target_kb: usize) -> Vec<Html> {
  let count = (target_kb * 1024) / 140;
  (0..count)
    .map(|i| h("article").attr("class", "card").attr("data-id", format!("{i}")).child(h("p").text("Server-side rendered card content with safe text for full-document throughput benchmarking.")))
    .collect()
}

fn make_sized_structured_doc(target_kb: usize) -> Html {
  document(
    "en",
    h("head").child(charset("utf-8")).child(title("Full Doc Bench")).child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
    h("body")
      .attr("class", "app-shell")
      .child(html_attrs().attr("dir", "ltr").attr("data-theme", "dark").attr("class", "js"))
      .child(body_attrs().attr("class", "hydrated").attr("data-route", "/bench"))
      .child(head([meta("description", "Full-document SSR benchmark"), h("link").attr("rel", "preload").attr("href", "/font.woff2").attr("as", "font").attr("crossorigin", "anonymous")]))
      .child(h("main").children(make_sized_body_nodes(target_kb))),
  )
}

fn make_sized_raw_shell_doc(target_kb: usize) -> Html {
  let body_str = "<article class=\"card\"><p>Server-side rendered card content with safe text for full-document throughput benchmarking.</p></article>".repeat((target_kb * 1024) / 132);
  fragment([
    raw("<!doctype html><html lang=\"en\" class=\"root\"><head><meta charset=\"utf-8\"><title>Raw Shell</title></head><body class=\"app-shell\"><main>"),
    raw(body_str),
    html_attrs().attr("dir", "ltr").attr("data-theme", "dark").attr("class", "js"),
    body_attrs().attr("class", "hydrated").attr("data-route", "/bench"),
    head([meta("description", "Raw shell SSR benchmark"), h("link").attr("rel", "preload").attr("href", "/font.woff2").attr("as", "font").attr("crossorigin", "anonymous")]),
    raw("</main></body></html>"),
  ])
}

fn make_nested_template_ooo_page(boundaries: usize) -> Html {
  let slots: Vec<Html> = (0..boundaries)
    .map(|i| {
      suspense(h("div").text("loading"), async move {
        h("section")
          .attr("data-slot", format!("{i}"))
          .child(h("template").attr("class", "inner-tpl").child(h("div").attr("class", "tpl-body").text(format!("Nested template content #{i} with <safe> text"))))
          .child(h("p").text(format!("After nested template #{i}")))
      })
    })
    .collect();
  document("en", h("head").child(charset("utf-8")).child(title("Nested OOO")), h("body").child(h("main").children(slots)))
}

fn make_blocking_doc(target_kb: usize, boundaries: usize) -> Html {
  let mut children = make_sized_body_nodes(target_kb);
  for i in 0..boundaries {
    children.push(blocking(async move { h("section").attr("data-blk", format!("{i}")).child(h("p").text(format!("Critical blocking payload #{i}"))) }));
  }
  document("en", h("head").child(charset("utf-8")).child(title("Blocking Bench")), h("body").child(h("main").children(children)))
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_extended() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let no_nonce = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
  let ooo_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_streaming_mode(StreamingMode::OutOfOrder);

  for (kb, iters) in [(50, 400), (250, 100), (500, 50)] {
    let label = format!("render_to_string_struct_{kb}kb");
    bench(&label, iters, || {
      let page = make_sized_structured_doc(kb);
      let html = rt.block_on(render_to_string_with_options(page, &no_nonce)).expect("render");
      black_box(html.len());
    });
    let label = format!("render_to_string_raw_{kb}kb");
    bench(&label, iters, || {
      let page = make_sized_raw_shell_doc(kb);
      let html = rt.block_on(render_to_string_with_options(page, &no_nonce)).expect("render");
      black_box(html.len());
    });
    let label = format!("stream_ttfb_raw_{kb}kb");
    bench(&label, iters, || {
      let page = make_sized_raw_shell_doc(kb);
      let opts = ooo_opts.clone();
      let first = rt.block_on(async move {
        let mut s = render_stream_with_options(page, opts);
        s.next().await.expect("first").expect("ok").len()
      });
      black_box(first);
    });
  }

  for (n, iters) in [(10, 2_000), (30, 1_000), (50, 500)] {
    let label = format!("ooo_nested_templates_{n}");
    bench(&label, iters, || {
      let page = make_nested_template_ooo_page(n);
      let opts = ooo_opts.clone();
      let total = rt.block_on(async move {
        let mut s = render_stream_with_options(page, opts);
        let mut bytes = 0usize;
        while let Some(c) = s.next().await {
          bytes += c.expect("chunk").len();
        }
        bytes
      });
      black_box(total);
    });
  }

  for (kb, iters) in [(50, 300), (250, 80)] {
    for b in [0, 1, 10] {
      let label = format!("prepare_stream_blocking_{kb}kb_{b}b");
      bench(&label, iters, || {
        let page = make_blocking_doc(kb, b);
        let opts = ooo_opts.clone();
        let total = rt.block_on(async move {
          let prep = prepare_stream_with_options(page, opts).await.expect("prep");
          let mut s = prep.into_stream();
          let mut bytes = 0usize;
          while let Some(c) = s.next().await {
            bytes += c.expect("chunk").len();
          }
          bytes
        });
        black_box(total);
      });
    }
  }
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_concurrent_boundaries() {
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  };
  use std::task::{Context, Poll, Waker};
  use std::time::Instant;

  struct CountingGate {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
    polls: Arc<AtomicUsize>,
  }
  impl CountingGate {
    fn new(polls: Arc<AtomicUsize>) -> Arc<Self> {
      Arc::new(Self { ready: AtomicBool::new(false), waker: Mutex::new(None), polls })
    }
    fn open(&self) {
      self.ready.store(true, Ordering::Release);
      if let Some(w) = self.waker.lock().expect("waker lock").take() {
        w.wake();
      }
    }
  }
  struct GateFuture(Arc<CountingGate>, usize);
  impl Future for GateFuture {
    type Output = Html;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      self.0.polls.fetch_add(1, Ordering::Relaxed);
      if self.0.ready.load(Ordering::Acquire) {
        return Poll::Ready(h("div").text(format!("slot-{}", self.1)));
      }
      *self.0.waker.lock().expect("waker lock") = Some(cx.waker().clone());
      if self.0.ready.load(Ordering::Acquire) { Poll::Ready(h("div").text(format!("slot-{}", self.1))) } else { Poll::Pending }
    }
  }

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let counts = [1usize, 8, 16, 32, 64, 65, 128];

  println!("mode,M,median_us,min_us,polls");
  for mode in ["ooo", "in_order", "blocking"] {
    for m in counts {
      let iters: usize = if m >= 64 { 150 } else { 400 };
      let warmup: usize = 20;
      let mut samples = Vec::with_capacity(iters);
      let mut last_polls = 0usize;

      for iter in 0..(warmup + iters) {
        let polls = Arc::new(AtomicUsize::new(0));
        let gates: Vec<Arc<CountingGate>> = (0..m).map(|_| CountingGate::new(Arc::clone(&polls))).collect();
        let ctrl = AbortController::new();
        let mut opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_abort_signal(ctrl.signal());
        if mode == "in_order" {
          opts = opts.with_streaming_mode(StreamingMode::InOrder);
        } else {
          opts = opts.with_streaming_mode(StreamingMode::OutOfOrder);
        }

        let nodes: Vec<Html> = gates
          .iter()
          .enumerate()
          .map(|(i, g)| {
            let fut = GateFuture(Arc::clone(g), i);
            if mode == "blocking" { blocking(fut) } else { suspense(h("span").text("..."), fut) }
          })
          .collect();
        let page = document("en", h("head").child(charset("utf-8")).child(title("Bench")), h("body").child(h("main").children(nodes)));

        let start = Instant::now();
        let total = rt.block_on(async move {
          let driver = tokio::spawn(async move {
            tokio::task::yield_now().await;
            for g in gates.into_iter().rev() {
              g.open();
              tokio::task::yield_now().await;
            }
          });
          let mut bytes = 0usize;
          if mode == "blocking" {
            let prep = prepare_stream_with_options(page, opts).await.expect("prepare");
            let mut s = prep.into_stream();
            while let Some(c) = s.next().await {
              bytes += c.expect("chunk").len();
            }
          } else {
            let mut s = render_stream_with_options(page, opts);
            while let Some(c) = s.next().await {
              bytes += c.expect("chunk").len();
            }
          }
          driver.await.expect("driver");
          bytes
        });
        let elapsed = start.elapsed();
        black_box(total);
        if iter >= warmup {
          samples.push(elapsed.as_nanos());
          last_polls = polls.load(Ordering::Relaxed);
        }
      }
      samples.sort_unstable();
      let median_us = samples[samples.len() / 2] as f64 / 1000.0;
      let min_us = samples[0] as f64 / 1000.0;
      println!("{mode},{m},{median_us:.2},{min_us:.2},{last_polls}");
    }
  }
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_ppr_vs_live() {
  use cordis_ssr::{PostponedSlots, postpone, prerender, resume};

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_streaming_mode(StreamingMode::OutOfOrder);

  // Realistic static shell (~50KB of product catalog markup + head + inline script/style) with 4 dynamic slots.
  let make_shell = |live: bool| {
    let mut children = make_sized_body_nodes(50);
    for i in 0..4 {
      let key = format!("slot-{i}");
      let fb = h("div").attr("class", "skel").text(format!("loading-{i}"));
      if live {
        children.push(suspense(fb, async move { h("section").attr("data-slot", format!("{i}")).text(format!("dynamic-payload-{i}")) }));
      } else {
        children.push(postpone(key, fb));
      }
    }
    document(
      "en",
      h("head")
        .child(charset("utf-8"))
        .child(title("PPR Bench"))
        .child(h("style").text("body{margin:0;font-family:sans-serif}"))
        .child(h("script").text("window.__APP__=1;"))
        .child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
      h("body").child(h("main").children(children)),
    )
  };

  let postponed = rt.block_on(prerender(make_shell(false))).expect("prerender");

  bench("ppr_resume_50kb_4_slots", 500, || {
    let mut slots = PostponedSlots::new();
    for i in 0..4 {
      slots = slots.insert(format!("slot-{i}"), async move { h("section").attr("data-slot", format!("{i}")).text(format!("dynamic-payload-{i}")) });
    }
    let opts = opts.clone();
    let total = rt.block_on(async {
      let mut s = resume(&postponed, slots, opts);
      let mut bytes = 0usize;
      while let Some(c) = s.next().await {
        bytes += c.expect("chunk").len();
      }
      bytes
    });
    black_box(total);
  });

  bench("live_render_stream_50kb_4_slots", 500, || {
    let page = make_shell(true);
    let opts = opts.clone();
    let total = rt.block_on(async {
      let mut s = render_stream_with_options(page, opts);
      let mut bytes = 0usize;
      while let Some(c) = s.next().await {
        bytes += c.expect("chunk").len();
      }
      bytes
    });
    black_box(total);
  });
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_ppr_in_order_resume() {
  use cordis_ssr::{PostponedSlots, postpone, prepare_resume, prerender};

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let nonce = "dGVzdG5vbmNlMTIzNDU2Nzg";
  let io_opts_nonce = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder);
  let io_opts_per_req = RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_streaming_mode(StreamingMode::InOrder);

  let make_state = |slot_count: usize, nonces_per_slot: usize, head_static_nonces: usize, tail_static_nonces: usize| {
    let mut head_el = h("head").child(charset("utf-8")).child(title("PPR InOrder Bench"));
    for j in 0..head_static_nonces {
      head_el = head_el.child(h("style").text(format!(".hd-{j}{{color:green}}")));
    }
    let mut children = Vec::with_capacity(slot_count + tail_static_nonces);
    for i in 0..slot_count {
      let fb_nodes: Vec<Html> = (0..nonces_per_slot).map(|j| h("style").text(format!(".fb-{i}-{j}{{color:red}}"))).collect();
      children.push(postpone(format!("s{i}"), fragment(fb_nodes)));
    }
    for j in 0..tail_static_nonces {
      children.push(h("style").text(format!(".st-{j}{{color:blue}}")));
    }
    let page = document("en", head_el, h("body").child(h("main").children(children)));
    rt.block_on(prerender(page)).expect("prerender")
  };

  for (label, slot_count, nonces_per_slot, head_static, tail_static, iters, opts) in [
    ("ppr_io_prep_256s_1024n_fb_only", 256, 4, 0, 0, 500, &io_opts_per_req),
    ("ppr_io_prep_256s_1024n_early_exit", 256, 4, 1, 0, 500, &io_opts_nonce),
    ("ppr_io_prep_256s_1024n_mixed", 256, 4, 0, 16, 500, &io_opts_nonce),
    ("ppr_io_prep_4s_16n_fb_only", 4, 4, 0, 0, 5_000, &io_opts_per_req),
    ("ppr_io_prep_4s_16n_mixed", 4, 4, 2, 2, 5_000, &io_opts_nonce),
  ] {
    let state = make_state(slot_count, nonces_per_slot, head_static, tail_static);
    let keys: Vec<String> = (0..slot_count).map(|i| format!("s{i}")).collect();
    let _guard = rt.enter();
    let warmup = (iters / 10).max(20);
    let mut samples = Vec::with_capacity(iters as usize);
    for iter in 0..(warmup + iters) {
      let mut slots = PostponedSlots::new();
      for k in &keys {
        slots = slots.insert(k.clone(), async { h("p").text("ok") });
      }
      let req_opts = opts.clone();
      let start = std::time::Instant::now();
      let prep = prepare_resume(black_box(&state), slots, req_opts).expect("prepare_resume");
      let elapsed = start.elapsed();
      black_box(prep);
      if iter >= warmup {
        samples.push(elapsed.as_nanos());
      }
    }
    samples.sort_unstable();
    let median_us = samples[samples.len() / 2] as f64 / 1_000.0;
    let min_us = samples[0] as f64 / 1_000.0;
    println!("{label:<42} median={median_us:>8.2} us  min={min_us:>8.2} us  (n={iters})");
  }
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_escape_swar() {
  let json_clean_24 = r#"{"id":123,"ok":true}"#;
  let json_clean_64 = r#"{"user":{"id":12345,"name":"Alice Smith","active":true}}"#;
  let json_clean_112 = r#"{"user":{"id":12345,"name":"Alice Smith","roles":["admin","editor"],"active":true,"theme":"dark"}}"#;
  let json_clean_512 = r#"{"user":{"id":12345,"name":"Alice Smith","roles":["admin","editor"],"active":true,"prefs":{"theme":"dark","lang":"en-US"}}}"#.repeat(4);
  let json_dirty_64 = r#"{"html":"<script>alert(1)</script> & <b>hi</b>","ok":1}"#;
  let json_dirty_512 = "{\"html\":\"<script>alert(1)</script> & <b>hi</b>\",\"sep\":\"a\u{2028}b\",\"gt\":\"x>y\",\"ok\":1234567890}".repeat(5);

  bench("escape_script_json_clean_24", 1_000_000, || {
    black_box(escape_script_json(black_box(json_clean_24)));
  });
  bench("escape_script_json_clean_64", 1_000_000, || {
    black_box(escape_script_json(black_box(json_clean_64)));
  });
  bench("escape_script_json_clean_112", 1_000_000, || {
    black_box(escape_script_json(black_box(json_clean_112)));
  });
  bench("escape_script_json_clean_512", 500_000, || {
    black_box(escape_script_json(black_box(&json_clean_512)));
  });
  bench("escape_script_json_dirty_64", 200_000, || {
    black_box(escape_script_json(black_box(json_dirty_64)));
  });
  bench("escape_script_json_dirty_512", 100_000, || {
    black_box(escape_script_json(black_box(&json_dirty_512)));
  });
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_escape_16_127() {
  use cordis_ssr::__internal::{find_attr_escape, find_text_escape};

  let text_clean_64 = "Server-side rendered HTML content without any special characters";
  let text_clean_112 = "Server-side rendered HTML content without any special characters in this hundred and twelve byte clean benchmark";
  let text_dirty_24_early = "A & B clean text padding";
  let text_dirty_64_early = "A & B server-side rendered HTML content without special trailing";
  let text_dirty_64_late = "Server-side rendered HTML content without special chars until <&";
  let text_dirty_112_early = "A < B server-side rendered HTML content without any special characters in this hundred and twelve byte benchmark";
  let text_dirty_112_mid = "Server-side rendered HTML content with a single & right in the middle of this hundred and twelve byte benchmark!";
  let attr_clean_112 = "https://cdn.example.com/assets/v2/bundles/app.min.abcdef0123456789/chunks/dashboard-overview-panel.production.js";
  let attr_dirty_64_early = "x=\"1\" https://cdn.example.com/assets/v2/bundles/app.min.01234.js";
  let attr_dirty_112_early = "x=\"1\" https://cdn.example.com/assets/v2/bundles/app.min.abcdef0123456789/chunks/dashboard-overview-panel.prod.js";
  let attr_dirty_112_late = "https://cdn.example.com/assets/v2/bundles/app.min.abcdef0123456789/chunks/dashboard-overview-panel.prod.js?a=1&b";

  let mut buf = String::with_capacity(256);

  bench("find_text_clean_64", 2_000_000, || {
    black_box(find_text_escape(black_box(text_clean_64.as_bytes())));
  });
  bench("find_text_clean_112", 2_000_000, || {
    black_box(find_text_escape(black_box(text_clean_112.as_bytes())));
  });
  bench("find_text_dirty_24_early", 2_000_000, || {
    black_box(find_text_escape(black_box(text_dirty_24_early.as_bytes())));
  });
  bench("find_text_dirty_64_early", 2_000_000, || {
    black_box(find_text_escape(black_box(text_dirty_64_early.as_bytes())));
  });
  bench("find_text_dirty_64_late", 2_000_000, || {
    black_box(find_text_escape(black_box(text_dirty_64_late.as_bytes())));
  });
  bench("find_text_dirty_112_early", 2_000_000, || {
    black_box(find_text_escape(black_box(text_dirty_112_early.as_bytes())));
  });
  bench("find_text_dirty_112_mid", 2_000_000, || {
    black_box(find_text_escape(black_box(text_dirty_112_mid.as_bytes())));
  });
  bench("find_attr_clean_112", 2_000_000, || {
    black_box(find_attr_escape(black_box(attr_clean_112.as_bytes())));
  });
  bench("find_attr_dirty_64_early", 2_000_000, || {
    black_box(find_attr_escape(black_box(attr_dirty_64_early.as_bytes())));
  });
  bench("find_attr_dirty_112_early", 2_000_000, || {
    black_box(find_attr_escape(black_box(attr_dirty_112_early.as_bytes())));
  });
  bench("find_attr_dirty_112_late", 2_000_000, || {
    black_box(find_attr_escape(black_box(attr_dirty_112_late.as_bytes())));
  });
  bench("write_text_dirty_64_early", 1_000_000, || {
    buf.clear();
    write_escaped_text(black_box(text_dirty_64_early), &mut buf);
    black_box(buf.len());
  });
  bench("write_text_dirty_112_early", 1_000_000, || {
    buf.clear();
    write_escaped_text(black_box(text_dirty_112_early), &mut buf);
    black_box(buf.len());
  });
  bench("write_attr_dirty_112_early", 1_000_000, || {
    buf.clear();
    write_escaped_attr(black_box(attr_dirty_112_early), &mut buf);
    black_box(buf.len());
  });
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_hot_paths() {
  use cordis_ssr::{
    __internal::{CleanHtmlScanState, scan_clean_html_chunk},
    DeferredPayload, defer_payload, is_safe_css,
  };

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::OutOfOrder);

  // 1. write_js_escaped_string via deferred streaming (1 KiB & 64 KiB clean and escaped JSON)
  let defer_clean_1k = "[1234567890,9876543210,true,false,null,42,3.14159,2.71828,1000000]".repeat(16);
  let defer_escaped_1k = r#"{"user":{"id":12345,"name":"Alice \"A\" Smith","bio":"<b>Hello & welcome</b>\nline2","path":"C:\\app\\ssr"}}"#.repeat(10);
  let defer_clean_64k = defer_clean_1k.repeat(64);
  let defer_escaped_64k = defer_escaped_1k.repeat(64);

  for (label, payload, iters) in [
    ("defer_js_escape_clean_1k", defer_clean_1k.as_str(), 10_000u32),
    ("defer_js_escape_escaped_1k", defer_escaped_1k.as_str(), 10_000u32),
    ("defer_js_escape_clean_64k", defer_clean_64k.as_str(), 1_000u32),
    ("defer_js_escape_escaped_64k", defer_escaped_64k.as_str(), 1_000u32),
  ] {
    bench(label, iters, || {
      let body = payload.to_owned();
      let page = document("en", h("head").child(charset("utf-8")), h("body").child(defer_payload("k", async move { DeferredPayload::Json(body) })));
      let req_opts = opts.clone();
      let total = rt.block_on(async move {
        let mut s = render_stream_with_options(page, req_opts);
        let mut bytes = 0usize;
        while let Some(c) = s.next().await {
          bytes += c.expect("chunk").len();
        }
        bytes
      });
      black_box(total);
    });
  }

  // 2. scan_clean_html_chunk (attribute-heavy HTML chunks, closing whitespace, unquoted attrs)
  let attr_heavy_html = concat!(
    r#"<article class="card shadow-lg rounded-xl" id="article-card-01" data-category="engineering" data-published="2026-12-30" aria-labelledby="heading-01">"#,
    r#"<header class="card-header flex items-center justify-between"><h2 id="heading-01" class="title-lg">Streaming SSR Performance</h2></header   >"#,
    r#"<div class="card-body" data-state=active tabindex=0 data-url=https://cdn.example.com/assets/v2/bundle.min.js>"#,
    r#"<a class="btn btn-primary" href="https://example.com/articles/1" rel="noopener noreferrer" target="_blank">Read Article</a  >"#, r#"</div></article   >"#
  )
  .repeat(16);
  let unquoted_heavy_html = r#"<input type=text name=username autocomplete=username placeholder=alice_smith maxlength=128 data-track=signup_form_field_01 disabled><div data-a=1234567890abcdef data-b=https://example.com/path/to/resource>ok</div>"#.repeat(32);

  bench("scan_clean_html_attr_heavy_8k", 100_000, || {
    let mut st = CleanHtmlScanState::default();
    black_box(scan_clean_html_chunk(black_box(&attr_heavy_html), &mut st));
    black_box(st);
  });
  bench("scan_clean_html_unquoted_7k", 100_000, || {
    let mut st = CleanHtmlScanState::default();
    black_box(scan_clean_html_chunk(black_box(&unquoted_heavy_html), &mut st));
    black_box(st);
  });

  // 3. is_safe_css (clean inline styles, commented CSS, and <style> blocks)
  let css_inline_clean = "display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 24px; color: #1f2937; background-color: #ffffff; border-radius: 8px;";
  let css_commented = "/* card layout variables and responsive grid rules for dashboard widgets */\n.card { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; /* spacing */ color: #111; background: #fafafa; border: 1px solid #ddd; }\n".repeat(16);
  let css_style_block = ".card { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; padding: 1.5rem; margin: 0 auto; max-width: 1200px; color: #111827; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 0.5rem; }\n".repeat(32);

  bench("is_safe_css_inline_clean", 500_000, || {
    black_box(is_safe_css(black_box(css_inline_clean)));
  });
  bench("is_safe_css_commented_3k", 50_000, || {
    black_box(is_safe_css(black_box(&css_commented)));
  });
  bench("is_safe_css_style_block_7k", 50_000, || {
    black_box(is_safe_css(black_box(&css_style_block)));
  });
}

#[cfg(feature = "json")]
#[test]
#[ignore]
fn perf_bench_cordis_ssr_import_map() {
  use cordis_ssr::{PostponedSlots, postpone, prerender, resume};

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let mut import_map = String::from(r#"{"imports":{"#);
  for i in 0..50 {
    if i > 0 {
      import_map.push(',');
    }
    import_map.push_str(&format!(r#""@app/mod-{i:02}":"/assets/chunks/mod-{i:02}.abcdef012345.mjs""#));
  }
  import_map.push_str("}}");
  let nonce = "dGVzdG5vbmNlMTIzNDU2Nzg";
  let sync_opts = RenderOptions::new().with_nonce(nonce).with_import_map(import_map.clone());
  let ooo_opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder).with_import_map(import_map.clone());

  bench("render_sync_50kb_import_map_2kb", 400, || {
    let page = make_sized_structured_doc(50);
    let html = rt.block_on(render_to_string_with_options(page, &sync_opts)).expect("render");
    black_box(html.len());
  });

  bench("render_sync_raw_50kb_import_map_2kb", 400, || {
    let page = make_sized_raw_shell_doc(50);
    let html = rt.block_on(render_to_string_with_options(page, &sync_opts)).expect("render");
    black_box(html.len());
  });

  let make_ppr_or_live = |live: bool| {
    let mut children = make_sized_body_nodes(50);
    for i in 0..4 {
      let fb = h("div").attr("class", "skel").text(format!("loading-{i}"));
      if live {
        children.push(suspense(fb, async move { h("section").attr("data-slot", format!("{i}")).text(format!("dynamic-{i}")) }));
      } else {
        children.push(postpone(format!("slot-{i}"), fb));
      }
    }
    document(
      "en",
      h("head").child(charset("utf-8")).child(title("ImportMap Bench")).child(h("script").text("window.__APP__=1;")).child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
      h("body").child(h("main").children(children)),
    )
  };

  bench("render_ooo_50kb_import_map_2kb", 400, || {
    let page = make_ppr_or_live(true);
    let opts = ooo_opts.clone();
    let total = rt.block_on(async {
      let mut s = render_stream_with_options(page, opts);
      let mut bytes = 0usize;
      while let Some(c) = s.next().await {
        bytes += c.expect("chunk").len();
      }
      bytes
    });
    black_box(total);
  });

  let postponed = rt.block_on(prerender(make_ppr_or_live(false))).expect("prerender");
  bench("ppr_resume_50kb_import_map_2kb", 500, || {
    let mut slots = PostponedSlots::new();
    for i in 0..4 {
      slots = slots.insert(format!("slot-{i}"), async move { h("section").attr("data-slot", format!("{i}")).text(format!("dynamic-{i}")) });
    }
    let opts = ooo_opts.clone();
    let total = rt.block_on(async {
      let mut s = resume(&postponed, slots, opts);
      let mut bytes = 0usize;
      while let Some(c) = s.next().await {
        bytes += c.expect("chunk").len();
      }
      bytes
    });
    black_box(total);
  });
}

#[test]
#[ignore]
fn perf_bench_cordis_ssr_suspense_list_and_server_islands() {
  use cordis_ssr::{RevealOrder, ServerIslandKey, ServerIslandKeyRing, ServerIslandRegistry, decrypt_server_island_payload_at, encrypt_server_island_props, server_island, suspense_list};
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  };
  use std::task::{Context, Poll, Waker};

  struct Gate {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
  }
  impl Gate {
    fn new() -> Arc<Self> {
      Arc::new(Self { ready: AtomicBool::new(false), waker: Mutex::new(None) })
    }
    fn open(&self) {
      self.ready.store(true, Ordering::Release);
      if let Some(w) = self.waker.lock().expect("waker").take() {
        w.wake();
      }
    }
  }
  struct GateFut(Arc<Gate>, usize);
  impl Future for GateFut {
    type Output = Html;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      if self.0.ready.load(Ordering::Acquire) {
        return Poll::Ready(h("div").text(format!("item-{}", self.1)));
      }
      *self.0.waker.lock().expect("waker") = Some(cx.waker().clone());
      if self.0.ready.load(Ordering::Acquire) { Poll::Ready(h("div").text(format!("item-{}", self.1))) } else { Poll::Pending }
    }
  }

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio rt");
  let ooo_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_streaming_mode(StreamingMode::OutOfOrder);

  for (label, order, count, iters) in [
    ("suspense_list_forwards_128_rev", RevealOrder::Forwards, 128usize, 200u32),
    ("suspense_list_backwards_128_fwd", RevealOrder::Backwards, 128usize, 200u32),
    ("suspense_list_together_128", RevealOrder::Together, 128usize, 200u32),
  ] {
    bench(label, iters, || {
      let gates: Vec<Arc<Gate>> = (0..count).map(|_| Gate::new()).collect();
      let items: Vec<Html> = gates.iter().enumerate().map(|(i, g)| suspense(h("span").text("..."), GateFut(Arc::clone(g), i))).collect();
      let page = document("en", h("head").child(charset("utf-8")).child(title("SL")), h("body").child(suspense_list(order, None, items)));
      let opts = ooo_opts.clone();
      let total = rt.block_on(async move {
        let driver = tokio::spawn(async move {
          tokio::task::yield_now().await;
          if matches!(order, RevealOrder::Backwards) {
            for g in gates {
              g.open();
            }
          } else {
            for g in gates.into_iter().rev() {
              g.open();
            }
          }
        });
        let mut s = render_stream_with_options(page, opts);
        let mut bytes = 0usize;
        while let Some(c) = s.next().await {
          bytes += c.expect("chunk").len();
        }
        driver.await.expect("driver");
        bytes
      });
      black_box(total);
    });
  }

  bench("suspense_list_nested_8x16", 200, || {
    let mut all_gates = Vec::with_capacity(128);
    let groups: Vec<Html> = (0..8)
      .map(|g_idx| {
        let items: Vec<Html> = (0..16)
          .map(|i| {
            let g = Gate::new();
            all_gates.push(Arc::clone(&g));
            suspense(h("span").text("..."), GateFut(g, g_idx * 16 + i))
          })
          .collect();
        suspense_list(if g_idx % 2 == 0 { RevealOrder::Backwards } else { RevealOrder::Together }, None, items)
      })
      .collect();
    let page = document("en", h("head").child(charset("utf-8")).child(title("Nested SL")), h("body").child(suspense_list(RevealOrder::Forwards, None, groups)));
    let opts = ooo_opts.clone();
    let total = rt.block_on(async move {
      let driver = tokio::spawn(async move {
        tokio::task::yield_now().await;
        for g in all_gates.into_iter().rev() {
          g.open();
        }
      });
      let mut s = render_stream_with_options(page, opts);
      let mut bytes = 0usize;
      while let Some(c) = s.next().await {
        bytes += c.expect("chunk").len();
      }
      driver.await.expect("driver");
      bytes
    });
    black_box(total);
  });

  // Server Island AEAD benchmarks
  let key = ServerIslandKey::from_bytes([0x42u8; 32]);
  let ring = ServerIslandKeyRing::new(key.clone());
  let cipher_ring = cordis_ssr::ServerIslandCipherRing::from_key_ring(&ring);
  let props: Vec<u8> = (0u8..128).collect();
  let token = encrypt_server_island_props(&key, "user_profile_card", &props).expect("encrypt");

  bench("server_island_encrypt_128b", 100_000, || {
    black_box(encrypt_server_island_props(black_box(&key), black_box("user_profile_card"), black_box(&props)).expect("enc"));
  });
  bench("server_island_decrypt_128b", 100_000, || {
    black_box(decrypt_server_island_payload_at(black_box(&ring), black_box("user_profile_card"), black_box(&token), 65536, 1_700_000_000).expect("dec"));
  });
  bench("server_island_cipher_ring_encrypt_128b", 100_000, || {
    black_box(cipher_ring.encrypt_props(black_box("user_profile_card"), black_box(&props)).expect("enc"));
  });
  bench("server_island_cipher_ring_decrypt_128b", 100_000, || {
    black_box(cipher_ring.decrypt_payload_at(black_box("user_profile_card"), black_box(&token), 65536, 1_700_000_000).expect("dec"));
  });

  let island_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_server_island_keys(ring.clone());
  bench("server_island_render_16_islands", 5_000, || {
    let nodes: Vec<Html> = (0..16).map(|i| server_island(format!("widget_{i}"), props.clone(), h("div").text("loading"))).collect();
    let page = document("en", h("head").child(charset("utf-8")).child(title("SI")), h("body").children(nodes));
    let html = rt.block_on(render_to_string_with_options(page, &island_opts)).expect("render");
    black_box(html.len());
  });

  let mut reg = ServerIslandRegistry::new().with_keys(ring);
  reg.register::<Vec<u8>, _, _>("user_profile_card", |p, _meta| async move { Ok(h("div").text(format!("len={}", p.len()))) }).expect("reg");
  let postcard_props = postcard::to_allocvec(&props).expect("postcard");
  let postcard_tok = encrypt_server_island_props(&key, "user_profile_card", &postcard_props).expect("enc");
  bench("server_island_registry_render", 20_000, || {
    let out = rt.block_on(reg.render("user_profile_card", Some(&postcard_tok))).expect("render");
    black_box(out.html.len());
  });
}
