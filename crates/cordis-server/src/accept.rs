//! Header-only `Accept` and `Accept-Encoding` content negotiation.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

fn extension_mime_type(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "avif" => "image/avif",
        "bin" | "octet-stream" => "application/octet-stream",
        "css" => "text/css",
        "csv" => "text/csv",
        "event-stream" | "sse" => "text/event-stream",
        "form" | "urlencoded" => "application/x-www-form-urlencoded",
        "gif" => "image/gif",
        "gz" => "application/gzip",
        "htm" | "html" => "text/html",
        "ico" => "image/vnd.microsoft.icon",
        "jpeg" | "jpg" => "image/jpeg",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "jsonld" => "application/ld+json",
        "md" => "text/markdown",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "multipart" => "multipart/form-data",
        "ogg" => "audio/ogg",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "tar" => "application/x-tar",
        "text" | "txt" => "text/plain",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "wav" => "audio/wav",
        "webm" => "video/webm",
        "webp" => "image/webp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "xhtml" => "application/xhtml+xml",
        "xml" => "application/xml",
        "yaml" | "yml" => "text/yaml",
        "zip" => "application/zip",
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy)]
struct AsciiCaseInsensitive<'a>(&'a str);

impl PartialEq for AsciiCaseInsensitive<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}
impl Eq for AsciiCaseInsensitive<'_> {}
impl Hash for AsciiCaseInsensitive<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for &b in self.0.as_bytes() {
            state.write_u8(b.to_ascii_lowercase());
        }
        state.write_u8(0xff);
    }
}

#[derive(Debug, Clone)]
struct MediaSpec<'a> {
    media_type: &'a str,
    subtype: &'a str,
    params: Vec<(&'a str, &'a str)>,
    q: f64,
    i: usize,
}

impl<'a> MediaSpec<'a> {
    fn param_get(&self, key: &str) -> Option<&'a str> {
        self.params
            .iter()
            .find(|&&(k, _)| k.eq_ignore_ascii_case(key))
            .map(|&(_, v)| v)
    }
}

#[derive(Debug, Clone, Copy)]
struct Priority {
    i: usize,
    o: isize,
    q: f64,
    s: u8,
}

struct SplitRespectingQuotes<'a> {
    input: &'a str,
    sep: u8,
    pos: usize,
    done: bool,
}

impl<'a> Iterator for SplitRespectingQuotes<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let bytes = self.input.as_bytes();
        let start = self.pos;
        let mut in_quotes = false;
        let mut idx = start;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if b == self.sep && !in_quotes {
                self.pos = idx + 1;
                return Some(&self.input[start..idx]);
            }
            idx += 1;
        }
        self.done = true;
        Some(&self.input[start..])
    }
}

#[doc(hidden)]
pub fn split_respecting_quotes(input: &str, sep: u8) -> impl Iterator<Item = &str> {
    SplitRespectingQuotes {
        input,
        sep,
        pos: 0,
        done: false,
    }
}

#[doc(hidden)]
pub fn split_parameters(s: &str) -> impl Iterator<Item = &str> {
    split_respecting_quotes(s, b';').map(str::trim)
}

fn parse_media_type(input: &str, i: usize) -> Option<MediaSpec<'_>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (type_part, rest_params) = match trimmed.find(';') {
        Some(idx) => (trimmed[..idx].trim(), Some(&trimmed[idx + 1..])),
        None => (trimmed, None),
    };
    let slash = type_part.find('/')?;
    let (media_type, subtype) = (&type_part[..slash], &type_part[slash + 1..]);
    if media_type.is_empty()
        || subtype.is_empty()
        || media_type.contains(|c: char| c.is_whitespace() || c == '/' || c == ';')
        || subtype.contains(|c: char| c.is_whitespace() || c == ';')
    {
        return None;
    }

    let mut params: Vec<(&str, &str)> = Vec::new();
    let mut param_index: Option<HashMap<AsciiCaseInsensitive<'_>, usize>> = None;
    let mut q = 1.0_f64;

    if let Some(raw_params) = rest_params {
        for kvp in split_parameters(raw_params) {
            let (raw_key, raw_val) = match kvp.find('=') {
                Some(idx) => (&kvp[..idx], Some(&kvp[idx + 1..])),
                None => (kvp, None),
            };
            let value = raw_val.map(|v| {
                v.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(v)
            });
            if raw_key.eq_ignore_ascii_case("q") {
                q = value
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(f64::NAN);
                break;
            }
            if let Some(val) = value {
                if let Some(ref mut index) = param_index {
                    if let Some(&pos) = index.get(&AsciiCaseInsensitive(raw_key)) {
                        params[pos] = (raw_key, val);
                    } else {
                        let pos = params.len();
                        params.push((raw_key, val));
                        index.insert(AsciiCaseInsensitive(raw_key), pos);
                    }
                } else if let Some(existing) = params
                    .iter_mut()
                    .find(|(k, _)| k.eq_ignore_ascii_case(raw_key))
                {
                    *existing = (raw_key, val);
                } else {
                    params.push((raw_key, val));
                    if params.len() > 16 {
                        let mut index = HashMap::with_capacity(params.len() * 2);
                        for (pos, &(k, _)) in params.iter().enumerate() {
                            index.insert(AsciiCaseInsensitive(k), pos);
                        }
                        param_index = Some(index);
                    }
                }
            }
        }
    }

    Some(MediaSpec {
        media_type,
        subtype,
        params,
        q,
        i,
    })
}

struct AcceptIndex<'a> {
    exact: HashMap<(AsciiCaseInsensitive<'a>, AsciiCaseInsensitive<'a>), Vec<MediaSpec<'a>>>,
    type_wild: HashMap<AsciiCaseInsensitive<'a>, Vec<MediaSpec<'a>>>,
    subtype_wild: HashMap<AsciiCaseInsensitive<'a>, Vec<MediaSpec<'a>>>,
    full_wild: Vec<MediaSpec<'a>>,
}

impl<'a> AcceptIndex<'a> {
    fn from_header(accept: &'a str) -> Self {
        let (mut exact, mut type_wild, mut subtype_wild, mut full_wild) = (
            HashMap::<_, Vec<_>>::new(),
            HashMap::<_, Vec<_>>::new(),
            HashMap::<_, Vec<_>>::new(),
            Vec::new(),
        );
        for (i, part) in split_respecting_quotes(accept, b',').enumerate() {
            let Some(spec) = parse_media_type(part.trim(), i) else {
                continue;
            };
            match (spec.media_type == "*", spec.subtype == "*") {
                (true, true) => full_wild.push(spec),
                (false, true) => type_wild
                    .entry(AsciiCaseInsensitive(spec.media_type))
                    .or_default()
                    .push(spec),
                (true, false) => subtype_wild
                    .entry(AsciiCaseInsensitive(spec.subtype))
                    .or_default()
                    .push(spec),
                (false, false) => exact
                    .entry((
                        AsciiCaseInsensitive(spec.media_type),
                        AsciiCaseInsensitive(spec.subtype),
                    ))
                    .or_default()
                    .push(spec),
            }
        }
        Self {
            exact,
            type_wild,
            subtype_wild,
            full_wild,
        }
    }

    fn get_media_type_priority(&self, parsed: &MediaSpec<'_>, index: usize) -> Priority {
        let mut priority = Priority {
            o: -1,
            q: 0.0,
            s: 0,
            i: index,
        };
        let mut check = |specs: &[MediaSpec<'_>]| {
            for spec in specs {
                if let Some(m) = specify(parsed, spec, index) {
                    let s_diff = (priority.s as i16) - (m.s as i16);
                    let better = if s_diff != 0 {
                        s_diff < 0
                    } else {
                        let q_diff = priority.q - m.q;
                        if q_diff != 0.0 && !q_diff.is_nan() {
                            q_diff < 0.0
                        } else {
                            priority.o - m.o < 0
                        }
                    };
                    if better {
                        priority = m;
                    }
                }
            }
        };
        if let Some(s) = self.exact.get(&(
            AsciiCaseInsensitive(parsed.media_type),
            AsciiCaseInsensitive(parsed.subtype),
        )) {
            check(s);
        }
        if let Some(s) = self.type_wild.get(&AsciiCaseInsensitive(parsed.media_type)) {
            check(s);
        }
        if let Some(s) = self.subtype_wild.get(&AsciiCaseInsensitive(parsed.subtype)) {
            check(s);
        }
        check(&self.full_wild);
        priority
    }
}

fn specify(parsed: &MediaSpec<'_>, spec: &MediaSpec<'_>, index: usize) -> Option<Priority> {
    let mut s = 0u8;
    if spec.media_type.eq_ignore_ascii_case(parsed.media_type) {
        s |= 4;
    } else if spec.media_type != "*" {
        return None;
    }
    if spec.subtype.eq_ignore_ascii_case(parsed.subtype) {
        s |= 2;
    } else if spec.subtype != "*" {
        return None;
    }
    if !spec.params.is_empty() {
        let all_match = spec.params.iter().all(|&(k, v)| {
            v == "*"
                || parsed
                    .param_get(k)
                    .map(|pv| pv.eq_ignore_ascii_case(v))
                    .unwrap_or_else(|| v.is_empty())
        });
        if all_match {
            s |= 1;
        } else {
            return None;
        }
    }
    Some(Priority {
        i: index,
        o: spec.i as isize,
        q: spec.q,
        s,
    })
}

fn compare_priorities(a: &Priority, b: &Priority) -> Ordering {
    b.q.partial_cmp(&a.q)
        .unwrap_or(Ordering::Equal)
        .then_with(|| b.s.cmp(&a.s))
        .then_with(|| a.o.cmp(&b.o))
        .then_with(|| a.i.cmp(&b.i))
}

fn ext_to_mime(candidate: &str) -> Option<&str> {
    if candidate.contains('/') {
        return Some(candidate);
    }
    let ext = candidate.strip_prefix('.').unwrap_or(candidate);
    if ext.bytes().any(|b| b.is_ascii_uppercase()) {
        extension_mime_type(&ext.to_ascii_lowercase())
    } else {
        extension_mime_type(ext)
    }
}

pub fn negotiate_accept_all(accept_header: Option<&str>) -> Vec<String> {
    let mut specs: Vec<MediaSpec<'_>> =
        split_respecting_quotes(accept_header.unwrap_or("*/*"), b',')
            .enumerate()
            .filter_map(|(i, part)| parse_media_type(part.trim(), i))
            .filter(|spec| spec.q > 0.0)
            .collect();
    specs.sort_by(|a, b| {
        b.q.partial_cmp(&a.q)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.i.cmp(&b.i))
    });
    specs
        .into_iter()
        .map(|s| format!("{}/{}", s.media_type, s.subtype))
        .collect()
}

pub fn negotiate_accept<'a>(accept_header: Option<&str>, types: &'a [&'a str]) -> Option<&'a str> {
    if types.is_empty() {
        return None;
    }
    let Some(accept) = accept_header.filter(|s| !s.is_empty()) else {
        return Some(types[0]);
    };
    let index = AcceptIndex::from_header(accept);
    let mut best: Option<(Priority, &'a str)> = None;
    for (idx, &candidate) in types.iter().enumerate() {
        let Some(parsed) = ext_to_mime(candidate).and_then(|m| parse_media_type(m, 0)) else {
            continue;
        };
        let priority = index.get_media_type_priority(&parsed, idx);
        if priority.q > 0.0
            && best
                .as_ref()
                .is_none_or(|(bp, _)| compare_priorities(&priority, bp) == Ordering::Less)
        {
            best = Some((priority, candidate));
        }
    }
    best.map(|(_, c)| c)
}

pub(crate) fn parse_qvalue(raw: &str) -> Option<f32> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    let val: f32 = raw.parse().ok()?;
    (val.is_finite() && (0.0..=1.0).contains(&val)).then_some(val)
}

fn canonical_encoding_name(token: &str) -> Cow<'_, str> {
    if token.eq_ignore_ascii_case("x-gzip") {
        Cow::Borrowed("gzip")
    } else if token.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(token.to_ascii_lowercase())
    } else {
        Cow::Borrowed(token)
    }
}

pub(crate) type ExplicitEncodings<'a> = HashMap<Cow<'a, str>, (f32, usize)>;

pub(crate) fn parse_accept_encoding(header: &str) -> (ExplicitEncodings<'_>, Option<f32>) {
    let mut explicit: ExplicitEncodings<'_> = HashMap::new();
    let mut wildcard_q: Option<f32> = None;
    for (idx, raw_item) in header.split(',').enumerate() {
        let item = raw_item.trim();
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0_f32;
        let mut valid_q = true;
        for param in parts {
            if let Some((k, v)) = param.trim().split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
            {
                match parse_qvalue(v.trim()) {
                    Some(parsed) => q = parsed,
                    None => {
                        valid_q = false;
                        break;
                    }
                }
            }
        }
        if !valid_q {
            continue;
        }
        if coding == "*" {
            wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.max(q)));
        } else {
            explicit
                .entry(canonical_encoding_name(coding))
                .and_modify(|(eq, _)| *eq = eq.max(q))
                .or_insert((q, idx));
        }
    }
    (explicit, wildcard_q)
}

pub fn negotiate_encodings_all(accept_encoding: Option<&str>) -> Vec<String> {
    let Some(header) = accept_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
        return vec!["identity".to_owned()];
    };
    let (explicit, wildcard_q) = parse_accept_encoding(header);
    let mut result: Vec<(String, f32, usize)> = explicit
        .into_iter()
        .filter(|(_, (q, _))| *q > 0.0)
        .map(|(name, (q, idx))| (name.into_owned(), q, idx))
        .collect();
    if let Some(wq) = wildcard_q
        && wq > 0.0
    {
        result.push(("*".to_owned(), wq, usize::MAX));
    }
    result.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.2.cmp(&b.2))
    });
    result.into_iter().map(|(name, _, _)| name).collect()
}

pub fn negotiate_encodings<'a>(
    accept_encoding: Option<&str>,
    encodings: &'a [&'a str],
) -> Option<&'a str> {
    if encodings.is_empty() {
        return None;
    }
    let Some(header) = accept_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
        return encodings
            .iter()
            .copied()
            .find(|e| e.eq_ignore_ascii_case("identity"));
    };
    let (explicit, wildcard_q) = parse_accept_encoding(header);
    let mut best: Option<(&'a str, f32)> = None;
    for &candidate in encodings {
        let canonical = canonical_encoding_name(candidate);
        let q = explicit
            .get(canonical.as_ref())
            .map(|&(q, _)| q)
            .unwrap_or_else(|| match wildcard_q {
                Some(wq) => wq,
                None if canonical == "identity" => 0.0001,
                None => 0.0,
            });
        if q > 0.0 && best.is_none_or(|(_, bq)| q > bq) {
            best = Some((candidate, q));
        }
    }
    best.map(|(enc, _)| enc)
}
