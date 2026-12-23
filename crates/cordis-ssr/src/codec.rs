//! Bounded `postcard` codec, base64 island props, and fragment envelopes.

use crate::escape::{sanitize_html_fragment, sanitize_url_attr};
use crate::{Html, SsrError, fragment, h, raw, style};
use base64::{DecodeError, Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;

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
    STANDARD.encode_string(b, out);
}
fn decode_base64(input: &str, max: usize) -> Result<Vec<u8>, SsrError> {
    let (b, err) = (input.as_bytes(), |m: &str| SsrError::Codec(m.into()));
    if b.len() > max.div_ceil(3).saturating_mul(4) || !b.len().is_multiple_of(4) {
        return Err(err("invalid base64 length"));
    }
    let out = STANDARD.decode(b).map_err(|e| match e {
        DecodeError::InvalidPadding | DecodeError::InvalidByte(_, b'=') => {
            err("invalid base64 padding")
        }
        DecodeError::InvalidLength(_) => err("invalid base64 length"),
        DecodeError::InvalidByte(_, _) | DecodeError::InvalidLastSymbol { .. } => {
            err("invalid base64")
        }
    })?;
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
