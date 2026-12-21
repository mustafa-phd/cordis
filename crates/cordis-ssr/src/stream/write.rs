//! Low-level HTML serialization, size estimation, island opening tags, and streaming node writers.

use std::borrow::Cow;
use std::fmt::Write as _;

use futures_util::future::BoxFuture;

use crate::escape::{
    is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
    sanitize_srcset_attr, sanitize_url_attr, valid_name, write_escaped_attr,
    write_escaped_template, write_escaped_text,
};
use crate::head::HeadCollector;
use crate::html::{ClientDirective, Html, SsrError, write_base64};

/// Inline O(1) swap runtime body that merges deferred `<template>` head chunks
/// with O(1) canonical key replacement, locates `<template id="cordis-s-{id}">`
/// Suspense markers via `document.getElementById`, removes fallback siblings up
/// to `<!--/cordis-s-{id}-->`, swaps resolved fragments via `s.replaceWith(t.content)`
/// with zero permanent wrapper elements, preserves keyboard focus, announces
/// non-alert updates politely, and self-removes `<script>` tags.
pub(super) const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';if(r==='stylesheet'){var u=e.getAttribute('href');if(u!==null)return 'ls:'+u;}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,3)==='ls:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";

pub(super) const CLOSING_DOCUMENT_TAIL: &str = "</body></html>";

pub(super) fn build_script_open(nonce: Option<&str>) -> String {
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 24));
    open.push_str("<script");
    if let Some(n) = nonce {
        open.push_str(" nonce=\"");
        write_escaped_attr(n, &mut open);
        open.push('"');
    }
    open.push('>');
    open
}

/// Non-allocating single-pass size estimator used to pre-size output buffers.
pub(super) fn estimate_html_size(html: &Html) -> usize {
    match html {
        Html::Empty => 0,
        Html::Text(t) => t.len(),
        Html::Raw(r) => r.len(),
        Html::Fragment(items) | Html::Head(items) => items.iter().map(estimate_html_size).sum(),
        Html::Element(e) => {
            let mut size = e.tag.len() + 2; // <tag>
            for (name, value) in &e.attrs {
                size += 1 + name.len();
                if let Some(v) = value {
                    size += 3 + v.len(); // ="..."
                }
            }
            if !is_void_tag(e.tag) {
                for child in &e.children {
                    size += estimate_html_size(child);
                }
                size += e.tag.len() + 3; // </tag>
            }
            size
        }
        Html::Suspense { fallback, .. } => estimate_html_size(fallback) + 96,
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            let directive_extra = match directive {
                None => 0,
                Some(ClientDirective::Load | ClientDirective::Idle | ClientDirective::Visible) => {
                    32
                }
                Some(ClientDirective::Media(q)) => 56 + q.len(),
                Some(ClientDirective::Only(hint)) => 48 + hint.as_ref().map_or(0, |h| h.len()),
            };
            name.len()
                + props.len().div_ceil(3) * 4
                + directive_extra
                + estimate_html_size(children)
                + 80
        }
    }
}

fn write_island_open_prefix(name: &str, directive: Option<&ClientDirective>, out: &mut String) {
    out.push_str("<cordis-island data-cordis-island=\"");
    write_escaped_attr(name, out);
    out.push('"');
    if let Some(dir) = directive {
        out.push_str(" data-cordis-client=\"");
        out.push_str(dir.as_str());
        out.push('"');
        match dir {
            ClientDirective::Media(query) => {
                out.push_str(" data-cordis-media=\"");
                write_escaped_attr(query, out);
                out.push('"');
            }
            ClientDirective::Only(Some(hint)) => {
                out.push_str(" data-cordis-only=\"");
                write_escaped_attr(hint, out);
                out.push('"');
            }
            ClientDirective::Load
            | ClientDirective::Idle
            | ClientDirective::Visible
            | ClientDirective::Only(None) => {}
        }
    }
    out.push_str(" data-cordis-props=\"");
}

/// Writes the canonical `<cordis-island ...>` opening tag using pre-encoded base64
/// `postcard` props and an optional [`ClientDirective`].
pub fn write_island_open_with_encoded_props(
    name: &str,
    encoded_props: &str,
    directive: Option<&ClientDirective>,
    out: &mut String,
) {
    write_island_open_prefix(name, directive, out);
    out.push_str(encoded_props);
    out.push_str("\">");
}

/// Writes the canonical `<cordis-island ...>` opening tag from raw binary `postcard`
/// `props` bytes and an optional [`ClientDirective`].
pub fn write_island_open(
    name: &str,
    props: &[u8],
    directive: Option<&ClientDirective>,
    out: &mut String,
) {
    write_island_open_prefix(name, directive, out);
    write_base64(props, out);
    out.push_str("\">");
}

pub(super) fn splice_head_markup(
    mut html: String,
    head_markup: &str,
    head_close_offset: Option<usize>,
) -> String {
    if head_markup.is_empty() {
        return html;
    }
    let pos = head_close_offset.or_else(|| html.find("</head>"));
    match pos {
        Some(pos) => html.insert_str(pos, head_markup),
        None => html.insert_str(0, head_markup),
    }
    html
}

pub(super) struct Pending {
    pub(super) id: u64,
    pub(super) error_fallback: Option<Box<Html>>,
    pub(super) content: BoxFuture<'static, Result<Html, SsrError>>,
}

pub(super) struct StreamWriteCtx<'a> {
    pub(super) head_collector: Option<&'a mut HeadCollector>,
    pub(super) head_close_offset: Option<&'a mut Option<usize>>,
    pub(super) pending: &'a mut Vec<Pending>,
    pub(super) next_id: &'a mut u64,
    pub(super) inside_template: bool,
    pub(super) collect_head_tag: bool,
}

/// Writes sanitized and HTML-escaped element attributes into `out`.
///
/// Skips invalid attribute names, drops inline `on*` event handlers and `srcdoc`
/// attributes in any ASCII case, sanitizes URL-bearing attributes with
/// [`sanitize_url_attr`], and sanitizes `srcset` attributes with
/// [`sanitize_srcset_attr`] before escaping.
pub(super) fn write_sanitized_attrs(
    attrs: &[(&'static str, Option<Cow<'static, str>>)],
    out: &mut String,
) {
    for (name, value) in attrs {
        if !valid_name(name) || is_event_handler_attr(name) || is_srcdoc_attr(name) {
            continue;
        }
        out.push(' ');
        out.push_str(name);
        if let Some(v) = value {
            out.push_str("=\"");
            if is_url_attr(name) {
                let sanitized = sanitize_url_attr(v);
                write_escaped_attr(&sanitized, out);
            } else if is_srcset_attr(name) {
                let sanitized = sanitize_srcset_attr(v);
                write_escaped_attr(&sanitized, out);
            } else {
                write_escaped_attr(v, out);
            }
            out.push('"');
        }
    }
}

/// Writes an [`Html`] tree for streaming shells or deferred `<template>` chunks.
///
/// Each `Suspense` boundary emits an HTML5-safe empty `<template id="cordis-s-{id}" data-cordis-s="{id}"></template>`
/// start marker, the un-wrapped fallback nodes directly, and a `<!--/cordis-s-{id}-->`
/// end comment so tables, lists, paragraphs, and Grid/Flexbox layouts stay valid.
pub(super) fn write_stream_node(html: Html, out: &mut String, ctx: &mut StreamWriteCtx<'_>) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => {
            if ctx.inside_template {
                write_escaped_template(&r, out);
            } else {
                out.push_str(&r);
            }
        }
        Html::Fragment(items) => {
            for item in items {
                write_stream_node(item, out, ctx);
            }
        }
        Html::Head(items) => {
            if let Some(hc) = ctx.head_collector.as_deref_mut() {
                hc.extend(items);
            } else {
                let prev_collect = ctx.collect_head_tag;
                ctx.collect_head_tag = false;
                for item in items {
                    write_stream_node(item, out, ctx);
                }
                ctx.collect_head_tag = prev_collect;
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_stream_node(child, out, ctx);
                }
                return;
            }
            out.push('<');
            out.push_str(e.tag);
            write_sanitized_attrs(&e.attrs, out);
            out.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            if ctx.collect_head_tag
                && !ctx.inside_template
                && e.tag.eq_ignore_ascii_case("head")
                && let Some(hc) = ctx.head_collector.as_deref_mut()
            {
                hc.extend(e.children);
                if let Some(offset) = ctx.head_close_offset.as_deref_mut()
                    && offset.is_none()
                {
                    *offset = Some(out.len());
                }
                out.push_str("</");
                out.push_str(e.tag);
                out.push('>');
                return;
            }
            for child in e.children {
                write_stream_node(child, out, ctx);
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), out);
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_stream_node(*children, out, ctx);
            ctx.collect_head_tag = prev_collect;
            out.push_str("</cordis-island>");
        }
        Html::Suspense {
            fallback,
            error_fallback,
            content,
        } => {
            let id = *ctx.next_id;
            *ctx.next_id += 1;
            let _ = write!(
                out,
                "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>"
            );
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_stream_node(*fallback, out, ctx);
            ctx.collect_head_tag = prev_collect;
            let _ = write!(out, "<!--/cordis-s-{id}-->");
            ctx.pending.push(Pending {
                id,
                error_fallback,
                content,
            });
        }
    }
}

/// Writes an [`Html`] node synchronously without spawning any nested `Suspense` futures
/// (used for terminal fallback cleanup when a stream is shutting down or timed out).
pub(super) fn write_static_fallback(
    html: Html,
    out: &mut String,
    mut head_collector: Option<&mut HeadCollector>,
) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => write_escaped_template(&r, out),
        Html::Fragment(items) => {
            for item in items {
                write_static_fallback(item, out, head_collector.as_deref_mut());
            }
        }
        Html::Head(items) => {
            if let Some(hc) = head_collector {
                hc.extend(items);
            } else {
                for item in items {
                    write_static_fallback(item, out, None);
                }
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_static_fallback(child, out, head_collector.as_deref_mut());
                }
                return;
            }
            out.push('<');
            out.push_str(e.tag);
            write_sanitized_attrs(&e.attrs, out);
            out.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            for child in e.children {
                write_static_fallback(child, out, head_collector.as_deref_mut());
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), out);
            write_static_fallback(*children, out, head_collector);
            out.push_str("</cordis-island>");
        }
        Html::Suspense { fallback, .. } => {
            write_static_fallback(*fallback, out, head_collector);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::{fragment, h};

    #[test]
    fn write_static_fallback_sanitizes_attrs_and_preserves_safe_urls() {
        let tree = fragment([
            h("a")
                .attr("href", "javascript:alert(1)")
                .attr("onclick", "evil()")
                .attr("ONERROR", "evil2()")
                .flag("srcdoc")
                .attr("class", "btn")
                .text("bad link"),
            h("iframe")
                .attr("src", "vbscript:msgbox(1)")
                .attr("srcdoc", "<script>alert(1)</script>")
                .attr("SRCDOC", "<b>x</b>"),
            h("form")
                .attr("action", "data:text/html,<script>alert(1)</script>")
                .child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
            h("video")
                .attr("poster", "data:image/svg+xml,<svg/>")
                .child(h("blockquote").attr("cite", "vbscript:foo")),
            h("object")
                .attr("data", "javascript:alert(2)")
                .child(h("use").attr("xlink:href", "DATA:text/html,hi")),
            h("img").attr(
                "srcset",
                "javascript:alert(1) 1x, https://example.com/ok.png 2x, data:text/html,x 3x",
            ),
            h("a")
                .attr("href", "https://example.com/safe?a=1&b=2")
                .attr("data-href", "javascript:kept-custom-attr")
                .text("ok"),
        ]);

        let mut out = String::new();
        write_static_fallback(tree, &mut out, None);

        assert!(!out.contains("onclick"));
        assert!(!out.contains("ONERROR"));
        assert!(!out.contains("srcdoc"));
        assert!(!out.contains("SRCDOC"));
        assert!(!out.contains("javascript:alert"));
        assert!(!out.contains("JAVASCRIPT:"));
        assert!(!out.contains("vbscript:"));
        assert!(!out.contains("data:text/html"));
        assert!(!out.contains("DATA:text/html"));
        assert!(!out.contains("data:image/svg+xml"));

        assert!(out.contains(r#"<a href="about:blank" class="btn">bad link</a>"#));
        assert!(out.contains(r#"<iframe src="about:blank"></iframe>"#));
        assert!(out.contains(
            r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#
        ));
        assert!(out.contains(
            r#"<video poster="about:blank"><blockquote cite="about:blank"></blockquote></video>"#
        ));
        assert!(out.contains(
            r#"<object data="about:blank"><use xlink:href="about:blank"></use></object>"#
        ));
        assert!(out.contains(
            r#"<img srcset="about:blank 1x, https://example.com/ok.png 2x, about:blank 3x">"#
        ));
        assert!(out.contains(
            r#"<a href="https://example.com/safe?a=1&amp;b=2" data-href="javascript:kept-custom-attr">ok</a>"#
        ));
    }
}
