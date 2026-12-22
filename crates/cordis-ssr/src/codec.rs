//! Bounded `postcard` codec, base64 island props, fragment envelopes, and Vite asset manifest.

use crate::escape::{sanitize_html_fragment, sanitize_url_attr};
use crate::{Html, SsrError, fragment, h, raw, style};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet};

pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn decode_postcard<T: DeserializeOwned>(b: &[u8], max: usize) -> Result<T, SsrError> {
    if b.len() > max {
        return Err(SsrError::Codec(format!("length {} > {max}", b.len())));
    }
    let mut de = postcard::Deserializer::from_bytes(b);
    let val = T::deserialize(&mut de)?;
    let ok = de.finalize()?.is_empty();
    ok.then_some(val)
        .ok_or_else(|| SsrError::Codec("trailing bytes".into()))
}
pub fn encode_island_props<T: Serialize>(props: &T) -> Result<String, SsrError> {
    let mut out = String::new();
    write_base64(&postcard::to_allocvec(props)?, &mut out);
    Ok(out)
}
pub fn decode_island_props<T: DeserializeOwned>(encoded: &str) -> Result<T, SsrError> {
    let raw = decode_base64(encoded, DEFAULT_MAX_ISLAND_PROPS_BYTES)?;
    decode_postcard(&raw, DEFAULT_MAX_ISLAND_PROPS_BYTES)
}
pub(crate) fn write_base64(b: &[u8], out: &mut String) {
    out.reserve(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let g = |i| u32::from(*c.get(i).unwrap_or(&0));
        let n = (g(0) << 16) | (g(1) << 8) | g(2);
        for i in 0..4 {
            let ch = if i > c.len() {
                b'='
            } else {
                B64[((n >> (18 - i * 6)) & 63) as usize]
            };
            out.push(ch as char);
        }
    }
}
fn decode_base64(input: &str, max: usize) -> Result<Vec<u8>, SsrError> {
    let (b, err) = (input.as_bytes(), |m: &str| SsrError::Codec(m.into()));
    if b.len() > max.div_ceil(3).saturating_mul(4) || !b.len().is_multiple_of(4) {
        return Err(err("invalid base64 length"));
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, c) in b.as_chunks::<4>().0.iter().enumerate() {
        let (pc, pd) = (c[2] == b'=', c[3] == b'=');
        if ((pc || pd) && i + 1 != b.len() / 4) || (pc && !pd) {
            return Err(err("invalid base64 padding"));
        }
        let d = |k| {
            B64.iter()
                .position(|&t| t == c[k])
                .ok_or_else(|| err("invalid base64"))
        };
        let n = ((d(0)? as u32) << 18)
            | ((d(1)? as u32) << 12)
            | if pc { 0 } else { (d(2)? as u32) << 6 }
            | if pd { 0 } else { d(3)? as u32 };
        out.extend_from_slice(&n.to_be_bytes()[1..4 - usize::from(pc) - usize::from(pd)]);
    }
    (out.len() <= max)
        .then_some(out)
        .ok_or_else(|| err("base64 limit exceeded"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentRequest {
    pub slot_id: u64,
    pub plugin: String,
    pub fragment: String,
    pub path: String,
    pub props: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
    Meta { name: String, content: String },
    Link { rel: String, href: String },
    Style(String),
}
impl HeadElement {
    pub fn into_html(self) -> Html {
        match self {
            Self::Meta { name, content } => h("meta").attr("name", name).attr("content", content),
            Self::Link { rel, href } => h("link")
                .attr("rel", rel)
                .attr("href", sanitize_url_attr(&href).into_owned()),
            Self::Style(css) => style(css),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
    Text(String),
    Markup(String),
    Error(String),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentResponse {
    pub slot_id: u64,
    pub head: Vec<HeadElement>,
    pub body: FragmentBody,
}
impl FragmentResponse {
    pub fn into_html(self) -> Result<Html, SsrError> {
        let body = match self.body {
            FragmentBody::Text(s) => Html::Text(s.into()),
            FragmentBody::Markup(m) => raw(sanitize_html_fragment(&m)),
            FragmentBody::Error(m) => return Err(SsrError::Deferred(m)),
        };
        Ok(if self.head.is_empty() {
            body
        } else {
            let hd = self.head.into_iter().map(HeadElement::into_html).collect();
            fragment([Html::Head(hd), body])
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AssetEntry {
    pub file: String,
    pub css: Vec<String>,
    pub imports: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetManifest {
    pub entries: HashMap<String, AssetEntry>,
    pub base: String,
}
impl AssetManifest {
    pub fn from_json(bytes: impl AsRef<[u8]>) -> Result<Self, SsrError> {
        let b = bytes.as_ref();
        if b.len() > DEFAULT_MAX_MANIFEST_BYTES {
            return Err(SsrError::Codec("manifest too large".into()));
        }
        #[cfg(not(target_arch = "wasm32"))]
        let entries = sonic_rs::from_slice(b).map_err(|e| SsrError::Codec(e.to_string()))?;
        #[cfg(target_arch = "wasm32")]
        let entries = serde_json::from_slice(b).map_err(|e| SsrError::Codec(e.to_string()))?;
        Ok(Self {
            entries,
            base: "/".into(),
        })
    }
    pub fn resolve_url(&self, path: &str) -> String {
        let t = path.trim_start_matches(|c: char| (c as u32) <= 0x20);
        let abs = t
            .find([':', '/', '?', '#'])
            .is_some_and(|i| t.as_bytes()[i] == b':');
        if self.base.is_empty() || abs {
            return path.to_owned();
        }
        format!(
            "{}/{}",
            self.base.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }
    pub fn resolve_entries<'m, 'k>(&'m self, keys: impl IntoIterator<Item = &'k str>) -> Vec<Html> {
        let mut seen = HashSet::<(u8, &'m str)>::new();
        let (mut b, mut st): ([Vec<&'m str>; 3], Vec<(&'m AssetEntry, bool)>) = Default::default();
        for k in keys {
            let Some((sk, e)) = self.entries.get_key_value(k) else {
                continue;
            };
            if !e.file.is_empty() && seen.insert((2, &e.file)) {
                b[2].push(&e.file);
            }
            if seen.insert((3, sk)) {
                st.push((e, true));
            }
            while let Some((c, root)) = st.pop() {
                for f in &c.css {
                    if !f.is_empty() && seen.insert((0, f)) {
                        b[0].push(f);
                    }
                }
                if !root && !c.file.is_empty() && seen.insert((1, &c.file)) {
                    b[1].push(&c.file);
                }
                for imp in c.imports.iter().rev() {
                    if let Some((ik, ie)) = self.entries.get_key_value(imp.as_str())
                        && seen.insert((3, ik))
                    {
                        st.push((ie, false));
                    }
                }
            }
        }
        let specs = [
            ("link", "rel", "stylesheet", "href"),
            ("link", "rel", "modulepreload", "href"),
            ("script", "type", "module", "src"),
        ];
        b.into_iter()
            .zip(specs)
            .flat_map(|(xs, (t, a, v, k))| {
                xs.into_iter().map(move |p| {
                    let u = sanitize_url_attr(&self.resolve_url(p)).into_owned();
                    h(t).attr(a, v).attr(k, u)
                })
            })
            .collect()
    }
}
