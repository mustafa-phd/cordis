use std::borrow::Cow;

use super::render_sync;
use cordis_ssr::*;

#[test]
fn escape_text_zero_alloc_and_xss() {
    let clean = "Hello, Cordis 123!";
    let escaped = escape_text(clean);
    assert!(matches!(escaped, Cow::Borrowed(_)));
    assert_eq!(escaped.as_ref(), clean);

    let xss = "<script>alert('xss' & \"1\")</script>";
    let escaped_xss = escape_text(xss);
    assert!(matches!(escaped_xss, Cow::Owned(_)));
    assert_eq!(
        escaped_xss.as_ref(),
        "&lt;script&gt;alert('xss' &amp; \"1\")&lt;/script&gt;"
    );
}

#[test]
fn escape_attr_zero_alloc_and_quotes() {
    let clean = "/dashboard/items?page=1";
    let escaped = escape_attr(clean);
    assert!(matches!(escaped, Cow::Borrowed(_)));
    assert_eq!(escaped.as_ref(), clean);

    let dirty = "\" onmouseover='alert(1)' & <tag>";
    let escaped_dirty = escape_attr(dirty);
    assert!(matches!(escaped_dirty, Cow::Owned(_)));
    assert_eq!(
        escaped_dirty.as_ref(),
        "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;"
    );
}

#[test]
fn escape_style_blocks_closing_tag_breakout() {
    let clean = "body { color: #111; background: linear-gradient(90deg, red, blue); }";
    let safe = escape_style(clean);
    assert!(matches!(safe, Cow::Borrowed(_)));
    assert_eq!(safe.as_ref(), clean);

    let attack = "body{} </style><script>alert(1)</script> </STYLE> <";
    let escaped = escape_style(attack);
    assert!(matches!(escaped, Cow::Owned(_)));
    assert_eq!(
        escaped.as_ref(),
        r"body{} <\/style><script>alert(1)<\/script> <\/STYLE> <"
    );
    assert!(!escaped.contains("</"));
}

#[test]
fn all_13_html5_void_tags_have_no_closing_tag() {
    assert_eq!(VOID_TAGS.len(), 13);
    let mut expected = String::new();
    let mut nodes = Vec::with_capacity(VOID_TAGS.len());
    for &tag in &VOID_TAGS {
        assert!(is_void_tag(tag));
        assert!(is_void_tag(&tag.to_ascii_uppercase()));
        nodes.push(h(tag).attr("data-v", "1"));
        expected.push_str(&format!("<{tag} data-v=\"1\">"));
    }
    assert!(!is_void_tag("div"));
    assert!(!is_void_tag("span"));

    let rendered = render_sync(fragment(nodes));
    assert_eq!(rendered, expected);
    for &tag in &VOID_TAGS {
        assert!(!rendered.contains(&format!("</{tag}>")));
    }
}

#[test]
fn style_helper_and_defense_in_depth_names() {
    let tree = fragment([
        style("a { color: red; } </style><img src=x onerror=alert(1)>"),
        h("div")
            .attr("on click", "bad()")
            .attr("data-ok", "a&b\"c")
            .attr("hidden", "")
            .child(h("bad>tag").text("kept")),
    ]);
    let rendered = render_sync(tree);
    assert_eq!(
        rendered,
        r#"<style>a { color: red; } <\/style><img src=x onerror=alert(1)></style><div data-ok="a&amp;b&quot;c" hidden="">kept</div>"#
    );
}

#[test]
fn is_void_tag_lengths_1_through_7_mixed_case() {
    // Length 1: none are void tags.
    for tag in ["a", "b", "i", "p", "P", "A"] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 2: br, hr
    for tag in ["br", "BR", "Br", "hr", "Hr", "HR"] {
        assert!(is_void_tag(tag), "{tag} must be void");
    }
    for tag in ["dd", "dl", "dt", "h1", "li", "ol", "td", "th", "tr", "ul"] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 3: col, img, wbr
    for tag in ["col", "CoL", "img", "IMG", "wbr", "WbR"] {
        assert!(is_void_tag(tag), "{tag} must be void");
    }
    for tag in ["div", "nav", "pre", "sub", "sup", "svg"] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 4: area, base, link, meta
    for tag in [
        "area", "ArEa", "base", "BASE", "link", "LiNk", "meta", "MeTa",
    ] {
        assert!(is_void_tag(tag), "{tag} must be void");
    }
    for tag in ["body", "code", "form", "head", "html", "main", "span"] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 5: embed, input, track
    for tag in ["embed", "EmBeD", "input", "INPUT", "track", "TrAcK"] {
        assert!(is_void_tag(tag), "{tag} must be void");
    }
    for tag in [
        "aside", "audio", "label", "style", "table", "tbody", "title",
    ] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 6: source
    for tag in ["source", "SOURCE", "SoUrCe"] {
        assert!(is_void_tag(tag), "{tag} must be void");
    }
    for tag in ["button", "canvas", "footer", "header", "script", "select"] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
    // Length 7+: none are void tags.
    for tag in ["article", "section", "details", "summary", "template", ""] {
        assert!(!is_void_tag(tag), "{tag} must not be void");
    }
}

#[test]
fn escape_template_neutralizes_case_insensitive_breakout() {
    let clean = "<p>hello <b>world</b></p>";
    let safe = escape_template(clean);
    assert!(matches!(safe, Cow::Borrowed(_)));
    assert_eq!(safe.as_ref(), clean);

    let attack = "hi</template><script>alert(1)</script></TEMPLATE ></TeMpLaTe>";
    let escaped = escape_template(attack);
    assert!(matches!(escaped, Cow::Owned(_)));
    assert!(!escaped.to_ascii_lowercase().contains("</template"));
    assert!(escaped.contains("&lt;/template><script>alert(1)</script>"));
    assert!(escaped.contains("&lt;/TEMPLATE >"));
    assert!(escaped.contains("&lt;/TeMpLaTe>"));

    // FragmentBody::Markup sanitizes executable tags and strips </template breakout sequences.
    let frag = FragmentResponse {
        slot_id: 1,
        head: Vec::new(),
        body: FragmentBody::Markup("ok</TeMpLaTe><script>evil()</script>".to_owned()),
    };
    let rendered = render_sync(frag.into_html().expect("markup into_html"));
    assert!(!rendered.to_ascii_lowercase().contains("</template"));
    assert!(!rendered.to_ascii_lowercase().contains("<script"));
    assert!(!rendered.contains("evil()"));
    assert_eq!(rendered, "ok");
}

#[test]
fn escape_script_json_zero_alloc_and_breakout_protection() {
    let clean = r#"{"ok":true,"count":42,"label":"Cordis SSR"}"#;
    let borrowed = escape_script_json(clean);
    assert!(matches!(borrowed, Cow::Borrowed(_)));
    assert_eq!(borrowed.as_ref(), clean);

    let attack =
        "{\"html\":\"</script><!--<img &>\u{2028}line\u{2029}para\",\"utf8\":\"日本語🚀\"}";
    let escaped = escape_script_json(attack);
    assert!(matches!(escaped, Cow::Owned(_)));
    assert_eq!(
        escaped.as_ref(),
        r#"{"html":"\u003c/script\u003e\u003c!--\u003cimg \u0026\u003e\u2028line\u2029para","utf8":"日本語🚀"}"#
    );
    assert!(!escaped.contains('<'));
    assert!(!escaped.contains('>'));
    assert!(!escaped.contains('&'));
    assert!(!escaped.contains('\u{2028}'));
    assert!(!escaped.contains('\u{2029}'));
}

#[test]
fn script_json_and_script_json_raw_emit_safe_application_json_script() {
    #[derive(serde::Serialize)]
    struct State<'a> {
        user: &'a str,
        bio: &'a str,
    }
    let state = State {
        user: "alice",
        bio: "</script><!-- & >\u{2028}\u{2029}",
    };
    let json = sonic_rs::to_string(&state).expect("serialize script json");
    let node = h("script")
        .attr("id", "cordis-state")
        .attr("type", "application/json")
        .child(raw(escape_script_json(&json).into_owned()));
    let rendered = render_sync(node);
    assert!(rendered.starts_with("<script id=\"cordis-state\" type=\"application/json\">"));
    assert!(rendered.ends_with("</script>"));
    assert!(!rendered.contains("<@/script>"));
    assert!(rendered.contains(r"\u003c/script\u003e\u003c!-- \u0026 \u003e\u2028\u2029"));

    let raw_node = h("script")
        .attr("id", "raw-state")
        .attr("type", "application/json")
        .child(raw(escape_script_json("{\"a\":\"<b>&</b>\"}").into_owned()));
    let raw_rendered = render_sync(raw_node);
    assert_eq!(
        raw_rendered,
        r#"<script id="raw-state" type="application/json">{"a":"\u003cb\u003e\u0026\u003c/b\u003e"}</script>"#
    );
}

#[test]
fn render_to_string_sanitizes_dangerous_attrs_and_preserves_safe_urls() {
    let tree = fragment([
        h("a")
            .attr("href", "javascript:alert(1)")
            .attr("onclick", "alert(1)")
            .attr("ONERROR", "alert(2)")
            .attr("srcdoc", "<script>evil()</script>")
            .attr("class", "link")
            .text("click"),
        h("img").attr("src", "vbscript:msgbox(1)").attr(
            "srcset",
            "javascript:alert(1) 1x, https://cdn.example.com/ok.png 2x, data:text/html,<svg/> 3x",
        ),
        h("form")
            .attr("action", "data:text/html,<script>1</script>")
            .child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
        h("video").attr("poster", "vbscript:evil"),
        h("blockquote").attr("cite", "data:text/plain,evil"),
        h("object").attr("data", "javascript:evil"),
        h("use").attr("xlink:href", "DATA:image/svg+xml,evil"),
        h("iframe")
            .attr("src", "https://example.com/embed")
            .attr("SRCDOC", "<b>nope</b>"),
        h("a")
            .attr("href", "/docs/getting-started")
            .attr("title", "safe")
            .text("docs"),
        h("img").attr("srcset", "/img/a.png 480w, https://example.com/b.png 1024w"),
    ]);

    let rendered = render_sync(tree);

    assert!(!rendered.contains("onclick"));
    assert!(!rendered.contains("ONERROR"));
    assert!(!rendered.contains("srcdoc"));
    assert!(!rendered.contains("SRCDOC"));
    assert!(!rendered.contains("javascript:"));
    assert!(!rendered.contains("JAVASCRIPT:"));
    assert!(!rendered.contains("vbscript:"));
    assert!(!rendered.contains("data:text/html"));
    assert!(!rendered.contains("data:text/plain"));
    assert!(!rendered.contains("DATA:image/svg+xml"));

    assert!(rendered.contains(r#"<a href="about:blank" class="link">click</a>"#));
    assert!(rendered.contains(
        r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x">"#
    ));
    assert!(rendered.contains(
        r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#
    ));
    assert!(rendered.contains(r#"<video poster="about:blank"></video>"#));
    assert!(rendered.contains(r#"<blockquote cite="about:blank"></blockquote>"#));
    assert!(rendered.contains(r#"<object data="about:blank"></object>"#));
    assert!(rendered.contains(r#"<use xlink:href="about:blank"></use>"#));
    assert!(rendered.contains(r#"<iframe src="https://example.com/embed"></iframe>"#));
    assert!(rendered.contains(r#"<a href="/docs/getting-started" title="safe">docs</a>"#));
    assert!(
        rendered.contains(r#"<img srcset="/img/a.png 480w, https://example.com/b.png 1024w">"#)
    );
}
