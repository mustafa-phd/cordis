//! WASM-safe deferred fragment request and response envelopes encoded with
//! binary `postcard` (no JSON).

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_FRAGMENT_BYTES, from_postcard_bounded};
use crate::escape::{escape_template, sanitize_html_fragment, sanitize_url_attr};
use crate::html::{Html, SsrError, fragment, h, raw, style, text};

/// Host-to-WASM-guest request to render a deferred SSR fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentRequest {
    /// Suspense slot identifier assigned by the host renderer.
    pub slot_id: u64,
    /// Target WASM plugin name.
    pub plugin: String,
    /// Named fragment entrypoint exported by the plugin.
    pub fragment: String,
    /// Request path being rendered.
    pub path: String,
    /// Opaque binary `postcard`-encoded props payload.
    pub props: Vec<u8>,
}

/// Escaped head element contributed by a WASM plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
    /// `<meta name="..." content="...">`
    Meta { name: String, content: String },
    /// `<link rel="..." href="...">`
    Link { rel: String, href: String },
    /// `<style>...</style>` (escaped via [`crate::escape_style`])
    Style(String),
}

impl HeadElement {
    /// Converts this head element into an escaped [`Html`] node.
    #[inline]
    pub fn into_html(self) -> Html {
        match self {
            Self::Meta { name, content } => h("meta").attr("name", name).attr("content", content),
            Self::Link { rel, href } => {
                let sanitized_href = match sanitize_url_attr(&href) {
                    Cow::Borrowed(s) if s == href => href,
                    sanitized => sanitized.into_owned(),
                };
                h("link").attr("rel", rel).attr("href", sanitized_href)
            }
            Self::Style(css) => style(css),
        }
    }
}

/// Payload returned by a WASM plugin for a deferred fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
    /// Plain text to be HTML-escaped by the host.
    Text(String),
    /// Pre-escaped HTML markup produced inside the WASM guest via `cordis-ssr`.
    Markup(String),
    /// Plugin-reported render error (triggers error-boundary `FALLBACK` or strict failure).
    Error(String),
}

/// WASM-guest-to-host response for a deferred SSR fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentResponse {
    /// Matching suspense slot identifier.
    pub slot_id: u64,
    /// Optional head elements contributed by the guest.
    pub head: Vec<HeadElement>,
    /// Fragment body or error.
    pub body: FragmentBody,
}

impl FragmentResponse {
    /// Converts the response (preserving any [`HeadElement`] entries) into an
    /// [`Html`] node or [`SsrError::Deferred`].
    ///
    /// [`FragmentBody::Markup`] is sanitized with [`crate::sanitize_html_fragment`]
    /// and any remaining `</template` sequences are escaped case-insensitively so
    /// untrusted guest markup cannot execute scripts or break out of `<template>` tags.
    #[inline]
    pub fn into_html(self) -> Result<Html, SsrError> {
        let body = match self.body {
            FragmentBody::Text(s) => text(s),
            FragmentBody::Markup(m) => {
                let sanitized = sanitize_html_fragment(&m);
                match escape_template(&sanitized) {
                    Cow::Borrowed(_) => raw(sanitized),
                    Cow::Owned(escaped) => raw(escaped),
                }
            }
            FragmentBody::Error(msg) => return Err(SsrError::Deferred(msg)),
        };
        if self.head.is_empty() {
            Ok(body)
        } else {
            let head_nodes = self.head.into_iter().map(HeadElement::into_html).collect();
            Ok(fragment([Html::Head(head_nodes), body]))
        }
    }

    /// Converts the response into an [`Html`] node for deferred `Suspense`
    /// streaming, sanitizing [`FragmentBody::Markup`] with
    /// [`crate::sanitize_html_fragment`].
    ///
    /// [`crate::HtmlStream`] also escapes any `</template` sequences in a single pass
    /// when writing the deferred `<template>` chunk.
    #[inline]
    pub fn into_deferred_html(self) -> Result<Html, SsrError> {
        let body = match self.body {
            FragmentBody::Text(s) => text(s),
            FragmentBody::Markup(m) => raw(sanitize_html_fragment(&m)),
            FragmentBody::Error(msg) => return Err(SsrError::Deferred(msg)),
        };
        if self.head.is_empty() {
            Ok(body)
        } else {
            let head_nodes = self.head.into_iter().map(HeadElement::into_html).collect();
            Ok(fragment([Html::Head(head_nodes), body]))
        }
    }
}

/// Serializes a [`FragmentRequest`] into binary `postcard` bytes.
#[inline]
pub fn encode_fragment_request(req: &FragmentRequest) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(req).map_err(SsrError::from)
}

/// Deserializes a [`FragmentRequest`] from binary `postcard` bytes.
#[inline]
pub fn decode_fragment_request(bytes: &[u8]) -> Result<FragmentRequest, SsrError> {
    from_postcard_bounded(bytes, DEFAULT_MAX_FRAGMENT_BYTES)
}

/// Serializes a [`FragmentResponse`] into binary `postcard` bytes.
#[inline]
pub fn encode_fragment_response(res: &FragmentResponse) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(res).map_err(SsrError::from)
}

/// Deserializes a [`FragmentResponse`] from binary `postcard` bytes.
#[inline]
pub fn decode_fragment_response(bytes: &[u8]) -> Result<FragmentResponse, SsrError> {
    from_postcard_bounded(bytes, DEFAULT_MAX_FRAGMENT_BYTES)
}
