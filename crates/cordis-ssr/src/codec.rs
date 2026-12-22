//! Bounded `postcard` codec, base64 island props, and fragment envelopes.

use crate::escape::{sanitize_html_fragment, sanitize_url_attr};
use crate::{Html, SsrError, fragment, h, raw, style};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;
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
