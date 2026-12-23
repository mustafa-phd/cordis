//! SIMD-accelerated HTML escaping, URL sanitization, and fragment sanitization.

use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, fmt::Write as _};

pub const VOID_TAGS: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];
const URL_ATTRS: &str = "src href cite data action poster formaction xlink:href";
const ALLOWED_TAGS: &str = "a abbr address article aside b bdi bdo blockquote br caption cite code col colgroup data dd del details dfn div dl dt em figcaption figure footer h1 h2 h3 h4 h5 h6 header hgroup hr i img ins kbd li main mark nav ol p picture pre q rp rt ruby s samp search section small span strong sub summary sup table tbody td tfoot th thead time tr u ul var wbr";
const RAW_DROP: &str = "iframe noembed noframes noscript plaintext script style textarea title xmp";
const NESTED_DROP: &str = "applet math object svg template";
const ALLOWED_ATTRS: &str = "alt class href id rel role src srcset target title";

fn in_list(s: &str, l: &str) -> bool {
    l.split(' ').any(|c| s.eq_ignore_ascii_case(c))
}
fn name_len(s: &str) -> usize {
    let ok = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':');
    s.bytes().take_while(ok).count()
}
macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
    pub fn is_void_tag(t) = VOID_TAGS.iter().any(|c| t.eq_ignore_ascii_case(c));
    pub(crate) fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
    pub fn is_url_attr(n) = in_list(n, URL_ATTRS);
    pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
    pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
    pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset");
);

type FindFn = fn(&str, usize) -> Option<usize>;
type EmitFn = fn(&str, usize, &mut String) -> usize;
fn write_rep(s: &str, mut p: usize, o: &mut String, find: FindFn, emit: EmitFn) {
    let mut last = 0;
    loop {
        o.push_str(&s[last..p]);
        last = p + emit(s, p, o);
        let Some(n) = find(s, last) else { break };
        p = n;
    }
    o.push_str(&s[last..]);
}
fn esc_byte(s: &str, p: usize, o: &mut String) -> usize {
    o.push_str(match s.as_bytes()[p] {
        b'&' => "&amp;",
        b'<' => "&lt;",
        b'>' => "&gt;",
        b'"' => "&quot;",
        _ => "&#39;",
    });
    1
}
macro_rules! def_esc {
    ($($cow:ident, $write:ident, $find:expr, $emit:expr);* $(;)?) => {$(
        pub fn $write(s: &str, o: &mut String) { if let Some(f) = ($find)(s, 0) { write_rep(s, f, o, $find, $emit); } else { o.push_str(s); } }
        pub fn $cow(s: &str) -> Cow<'_, str> { ($find)(s, 0).map_or(Cow::Borrowed(s), |f| { let mut o = String::with_capacity(s.len() + 8); write_rep(s, f, &mut o, $find, $emit); Cow::Owned(o) }) }
    )*};
}
def_esc!(
    escape_text, write_escaped_text, |s: &str, i: usize| memchr3(b'&', b'<', b'>', &s.as_bytes()[i..]).map(|r| i + r), esc_byte;
    escape_attr, write_escaped_attr, |s: &str, i: usize| { let sl = &s.as_bytes()[i..]; let a = memchr3(b'&', b'<', b'>', sl); memchr2(b'"', b'\'', &sl[..a.unwrap_or(sl.len())]).or(a).map(|r| i + r) }, esc_byte;
    escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
    escape_template, write_escaped_template, |s: &str, mut i: usize| { let b = s.as_bytes(); while i + 10 <= b.len() { let p = i + memchr(b'<', &b[i..=b.len() - 10])?; if b[p..p + 10].eq_ignore_ascii_case(b"</template") { return Some(p); } i = p + 1; } None }, |_, _, o| { o.push_str("&lt;"); 1 };
    escape_script_json, write_escaped_script_json, |s: &str, i: usize| s[i..].find(['<', '>', '&', '\u{2028}', '\u{2029}']).map(|r| i + r), |s: &str, p: usize, o: &mut String| { let c = s[p..].chars().next().expect("valid"); o.push_str(match c { '<' => r"\u003c", '>' => r"\u003e", '&' => r"\u0026", '\u{2028}' => r"\u2028", _ => r"\u2029" }); c.len_utf8() };
);

fn is_protocol_relative(t: &str) -> bool {
    let mut b = t.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
    matches!(
        (b.next(), b.next()),
        (Some(b'/' | b'\\'), Some(b'/' | b'\\'))
    )
}
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
    let t = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
    let bad = |i| t.as_bytes()[i] == b':' && !in_list(&t[..i], "http https mailto tel");
    Cow::Borrowed(
        if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(bad) {
            "about:blank"
        } else {
            t
        },
    )
}
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
    let (mut out, mut r, mut chg) = (String::new(), srcset, false);
    while !r.is_empty() {
        let ws = r.find(|c: char| !c.is_ascii_whitespace() && c != ',');
        let (w, rest) = r.split_at(ws.unwrap_or(r.len()));
        out.push_str(w);
        if rest.is_empty() {
            break;
        }
        let sp = rest.find(|c: char| c.is_ascii_whitespace());
        let (u, t) = rest.split_at(sp.unwrap_or(rest.len()));
        let (u, c) = u.strip_suffix(',').map_or((u, false), |s| (s, true));
        let cl = sanitize_url_attr(u);
        chg |= cl.as_ref() != u;
        out.push_str(&cl);
        let end = if c {
            out.push(',');
            0
        } else {
            memchr(b',', t.as_bytes()).map_or(t.len(), |i| i + 1)
        };
        out.push_str(&t[..end]);
        r = &t[end..];
    }
    if chg {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(srcset)
    }
}
pub(crate) fn clean_attr<'a>(n: &str, v: &'a str) -> Cow<'a, str> {
    match () {
        _ if is_url_attr(n) => sanitize_url_attr(v),
        _ if is_srcset_attr(n) => sanitize_srcset_attr(v),
        _ => Cow::Borrowed(v),
    }
}

fn decode_entities(s: &str) -> Cow<'_, str> {
    const E: [(&str, char); 5] = [
        ("lt", '<'),
        ("gt", '>'),
        ("amp", '&'),
        ("quot", '"'),
        ("apos", '\''),
    ];
    if memchr(b'&', s.as_bytes()).is_none() {
        return Cow::Borrowed(s);
    }
    let (mut out, mut r) = (String::with_capacity(s.len()), s);
    while let Some(i) = memchr(b'&', r.as_bytes()) {
        out.push_str(&r[..i]);
        r = &r[i + 1..];
        if let Some(n) = r.strip_prefix('#') {
            let (rad, d) = n.strip_prefix(['x', 'X']).map_or((10, n), |h| (16, h));
            let ok = |b: &u8| b.is_ascii_digit() || (rad == 16 && b.is_ascii_hexdigit());
            let k = d.bytes().take_while(ok).count();
            if k > 0 {
                let cp = u32::from_str_radix(&d[..k], rad).ok().filter(|&v| v > 0);
                out.push(cp.and_then(char::from_u32).unwrap_or('\u{FFFD}'));
                r = d[k..].strip_prefix(';').unwrap_or(&d[k..]);
                continue;
            }
        } else if let Some(e) = memchr(b';', &r.as_bytes()[..r.len().min(6)])
            && let Some(c) = E
                .iter()
                .find_map(|&(k, v)| r[..e].eq_ignore_ascii_case(k).then_some(v))
        {
            out.push(c);
            r = &r[e + 1..];
            continue;
        }
        out.push('&');
    }
    out.push_str(r);
    Cow::Owned(out)
}
fn split_tag(s: &str) -> Option<(&str, &str, bool)> {
    let (b, mut p) = (s.as_bytes(), 0);
    while p < b.len() {
        match b[p] {
            b'"' | b'\'' => p += memchr(b[p], &b[p + 1..])? + 2,
            b'/' if b.get(p + 1) == Some(&b'>') => return Some((&s[..p], &s[p + 2..], true)),
            b'>' => return Some((&s[..p], &s[p + 1..], false)),
            _ => p += 1,
        }
    }
    None
}
fn skip_markup_decl(r: &str) -> &str {
    if let Some(c) = r.strip_prefix("!--") {
        let mut end = c.find("-->").map_or(c.len(), |i| i + 3);
        if let Some(i) = c[..end].find("--!>") {
            end = i + 4;
        }
        c.strip_prefix('>')
            .or_else(|| c.strip_prefix("->"))
            .unwrap_or(&c[end..])
    } else if r
        .as_bytes()
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"![cdata["))
    {
        r[8..].find("]]>").map_or("", |i| &r[11 + i..])
    } else {
        memchr(b'>', r.as_bytes()).map_or("", |i| &r[i + 1..])
    }
}
fn skip_drop<'a>(mut r: &'a str, tag: &str, nested: bool) -> &'a str {
    if tag.eq_ignore_ascii_case("plaintext") {
        return "";
    }
    let mut d = 1usize;
    while d > 0 {
        let Some(lt) = memchr(b'<', r.as_bytes()) else {
            return "";
        };
        r = &r[lt + 1..];
        if nested && r.starts_with(['!', '?']) {
            r = skip_markup_decl(r);
            continue;
        }
        if let Some(a) = r.strip_prefix('/') {
            let n = name_len(a);
            let ok = a
                .as_bytes()
                .get(n)
                .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>'));
            if ok && a[..n].eq_ignore_ascii_case(tag) {
                let Some(gt) = memchr(b'>', &a.as_bytes()[n..]) else {
                    return "";
                };
                r = &a[n + gt + 1..];
                d -= 1;
            }
        } else if nested && r.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
            let Some((h, t, sc)) = split_tag(r) else {
                return "";
            };
            r = t;
            let n = name_len(h);
            let ok = h
                .as_bytes()
                .get(n)
                .is_none_or(|c| c.is_ascii_whitespace() || *c == b'/');
            if ok && in_list(&h[..n], RAW_DROP) {
                r = skip_drop(r, &h[..n], false);
            } else if ok && h[..n].eq_ignore_ascii_case(tag) && !sc {
                d += 1;
            }
        }
    }
    r
}
fn write_attrs(mut s: &str, out: &mut String) {
    while !s.is_empty() {
        s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        let nn = s
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/'))
            .unwrap_or(s.len());
        if nn == 0 {
            s = &s[s.len().min(1)..];
            continue;
        }
        let low = s[..nn].to_ascii_lowercase();
        s = s[nn..].trim_start();
        let val = s.strip_prefix('=').map(|a| {
            let a = a.trim_start();
            let (v, rest) = if let Some(&q @ (b'"' | b'\'')) = a.as_bytes().first() {
                let e = memchr(q, &a.as_bytes()[1..]).unwrap_or(a.len() - 1);
                (&a[1..1 + e], &a[(e + 2).min(a.len())..])
            } else {
                a.split_at(a.find(|c: char| c.is_ascii_whitespace()).unwrap_or(a.len()))
            };
            s = rest;
            v
        });
        let ok =
            low.starts_with("aria-") || low.starts_with("data-") || in_list(&low, ALLOWED_ATTRS);
        if valid_name(&low) && !is_event_handler_attr(&low) && !is_srcdoc_attr(&low) && ok {
            let _ = write!(out, " {low}");
            if let Some(rv) = val {
                let dec = decode_entities(rv);
                let _ = write!(out, "=\"{}\"", escape_attr(&clean_attr(&low, &dec)));
            }
        }
    }
}
pub fn sanitize_html_fragment(html: &str) -> String {
    let (mut out, mut r) = (String::with_capacity(html.len()), html);
    while let Some(lt) = memchr(b'<', r.as_bytes()) {
        write_escaped_text(&decode_entities(&r[..lt]), &mut out);
        r = &r[lt + 1..];
        if r.starts_with(['!', '?']) {
            r = skip_markup_decl(r);
        } else if let Some(a) = r.strip_prefix('/') {
            let Some(gt) = memchr(b'>', a.as_bytes()) else {
                return out;
            };
            let tag = &a[..name_len(a)];
            r = &a[gt + 1..];
            if in_list(tag, ALLOWED_TAGS) && !is_void_tag(tag) {
                let _ = write!(out, "</{}>", tag.to_ascii_lowercase());
            }
        } else if r.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
            let Some((h, t, sc)) = split_tag(r) else {
                return out;
            };
            let (tag, attrs) = h.split_at(name_len(h));
            r = t;
            if in_list(tag, RAW_DROP) || in_list(tag, NESTED_DROP) {
                if !sc || in_list(tag, RAW_DROP) {
                    r = skip_drop(r, tag, in_list(tag, NESTED_DROP));
                }
            } else if in_list(tag, ALLOWED_TAGS) {
                let _ = write!(out, "<{}", tag.to_ascii_lowercase());
                write_attrs(attrs, &mut out);
                out.push('>');
            }
        } else {
            out.push_str("&lt;");
        }
    }
    write_escaped_text(&decode_entities(r), &mut out);
    out
}
