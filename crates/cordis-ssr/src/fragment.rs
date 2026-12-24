use crate::http::format_link_header;
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
  Meta { name: String, content: String },
  Link { rel: String, href: String },
  Style(String),
  PropertyMeta { property: String, content: String },
  Charset(String),
  HttpEquiv { http_equiv: String, content: String },
  Preload { href: String, as_type: String, crossorigin: Option<String> },
}

impl HeadElement {
  pub fn byte_len(&self) -> usize {
    match self {
      Self::Meta { name, content } => name.len().saturating_add(content.len()),
      Self::Link { rel, href } => rel.len().saturating_add(href.len()),
      Self::Style(css) => css.len(),
      Self::PropertyMeta { property, content } => property.len().saturating_add(content.len()),
      Self::Charset(charset) => charset.len(),
      Self::HttpEquiv { http_equiv, content } => http_equiv.len().saturating_add(content.len()),
      Self::Preload { href, as_type, crossorigin } => href.len().saturating_add(as_type.len()).saturating_add(crossorigin.as_deref().map_or(0, str::len)),
    }
  }

  /// Formats this head element as an RFC 8288 HTTP `Link` preload header value when applicable and safe.
  pub fn to_link_header(&self) -> Option<String> {
    match self {
      Self::Link { rel, href } => format_link_header(href, rel, None, None),
      Self::Preload { href, as_type, crossorigin } => format_link_header(href, "preload", Some(as_type), crossorigin.as_deref()),
      _ => None,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtmlNode {
  Text(String),
  Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> },
}

impl Drop for HtmlNode {
  fn drop(&mut self) {
    let Self::Element { children, .. } = self else { return };
    if children.is_empty() {
      return;
    }
    let mut stack = core::mem::take(children);
    while let Some(mut node) = stack.pop() {
      if let Self::Element { children, .. } = &mut node {
        stack.extend(core::mem::take(children));
      }
    }
  }
}

impl HtmlNode {
  pub fn text(s: impl Into<String>) -> Self {
    Self::Text(s.into())
  }
  pub fn element(tag: impl Into<String>) -> Self {
    Self::Element { tag: tag.into(), attrs: Vec::new(), children: Vec::new() }
  }
  pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    if let Self::Element { attrs, .. } = &mut self {
      attrs.push((name.into(), value.into()));
    }
    self
  }
  pub fn child(self, child: impl Into<Self>) -> Self {
    self.children([child])
  }
  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Self>>) -> Self {
    if let Self::Element { children, .. } = &mut self {
      children.extend(items.into_iter().map(Into::into));
    }
    self
  }
}

impl From<String> for HtmlNode {
  fn from(s: String) -> Self {
    Self::Text(s)
  }
}

impl From<&str> for HtmlNode {
  fn from(s: &str) -> Self {
    Self::Text(s.to_owned())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
  Text(String),
  Nodes(Vec<HtmlNode>),
  Error(String),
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
pub struct FragmentResponse {
  pub slot_id: u64,
  pub head: Vec<HeadElement>,
  pub body: FragmentBody,
}

#[cfg(feature = "runtime")]
pub use runtime_ext::*;

#[cfg(feature = "runtime")]
mod runtime_ext {
  use super::{FragmentBody, FragmentResponse, HeadElement, HtmlNode};
  use crate::{
    error::SsrError,
    escape::{write_attr, write_escaped_style},
    html::{Attrs, Html, IntoHtml, fragment, style},
    http::{allowlisted_crossorigin, allowlisted_preload_as, is_same_origin_path},
    sanitize::{
      allowlisted_charset, allowlisted_fragment_tag, allowlisted_http_equiv, allowlisted_link_rel, allowlisted_meta_name, allowlisted_meta_property, is_allowed_fragment_attr_pair, is_safe_head_style,
      is_void_tag, sanitize_head_link_url,
    },
  };
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
  use serde::de::DeserializeOwned;
  use std::{borrow::Cow, prelude::v1::*};

  pub fn decode_postcard<T: DeserializeOwned>(b: &[u8], max: usize) -> Result<T, SsrError> {
    decode_postcard_with_limits(b, max, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| SsrError::Codec(e.to_string()))
  }

  impl HeadElement {
    fn visit<T>(&self, out: &mut T, on_void: impl FnOnce(&mut T, &'static str, &[(&'static str, &str)]), on_style: impl FnOnce(&mut T, &str)) {
      match self {
        Self::Meta { name, content } => {
          if let Some(valid_name) = allowlisted_meta_name(name) {
            on_void(out, "meta", &[("name", valid_name), ("content", content)]);
          }
        }
        Self::Link { rel, href } => {
          if let Some(canonical_rel) = allowlisted_link_rel(rel.trim())
            && let Some(clean_href) = sanitize_head_link_url(canonical_rel, href)
          {
            on_void(out, "link", &[("rel", canonical_rel), ("href", clean_href)]);
          }
        }
        Self::Style(css) => {
          if is_safe_head_style(css) {
            on_style(out, css);
          }
        }
        Self::PropertyMeta { property, content } => {
          if let Some(valid_prop) = allowlisted_meta_property(property) {
            on_void(out, "meta", &[("property", valid_prop), ("content", content)]);
          }
        }
        Self::Charset(charset) => {
          if let Some(canonical) = allowlisted_charset(charset.trim()) {
            on_void(out, "meta", &[("charset", canonical)]);
          }
        }
        Self::HttpEquiv { http_equiv, content } => {
          if let Some(canonical) = allowlisted_http_equiv(http_equiv.trim()) {
            on_void(out, "meta", &[("http-equiv", canonical), ("content", content)]);
          }
        }
        Self::Preload { href, as_type, crossorigin } => {
          let Some(canonical_as) = allowlisted_preload_as(as_type.trim()) else { return };
          let trimmed_href = href.trim();
          if !is_same_origin_path(trimmed_href) {
            return;
          }
          match crossorigin.as_deref() {
            None => on_void(out, "link", &[("rel", "preload"), ("href", trimmed_href), ("as", canonical_as)]),
            Some(co) => {
              if let Some(canonical_co) = allowlisted_crossorigin(co.trim()) {
                on_void(out, "link", &[("rel", "preload"), ("href", trimmed_href), ("as", canonical_as), ("crossorigin", canonical_co)]);
              }
            }
          }
        }
      }
    }
  }

  /// Returns `true` if `el` passes strict untrusted-plugin head validation and will be emitted.
  pub fn is_safe_head_element(el: &HeadElement) -> bool {
    let mut emitted = false;
    el.visit(&mut emitted, |flag, _, _| *flag = true, |flag, _| *flag = true);
    emitted
  }

  impl IntoHtml for HeadElement {
    type Output = Html;
    fn into_html(self) -> Html {
      let mut out = Html::Empty;
      self.visit(
        &mut out,
        |dst, tag, attrs| *dst = Html::Element(tag, attrs.iter().map(|&(k, v)| (Cow::Borrowed(k), Cow::Owned(v.to_owned()))).collect(), Vec::new()),
        |dst, css| *dst = style(css.to_owned()),
      );
      out
    }
  }

  impl IntoHtml for HtmlNode {
    type Output = Html;
    fn into_html(self) -> Html {
      enum ConvFrame {
        Enter(HtmlNode),
        Finish { tag: &'static str, attrs: Attrs, children_start: usize },
      }
      let mut stack = vec![ConvFrame::Enter(self)];
      let mut out = Vec::new();
      while let Some(frame) = stack.pop() {
        match frame {
          ConvFrame::Enter(mut node) => match &mut node {
            HtmlNode::Text(s) => out.push(Html::Text(std::mem::take(s).into())),
            HtmlNode::Element { tag, attrs, children } => {
              let Some(canonical_tag) = allowlisted_fragment_tag(tag) else {
                out.push(Html::Empty);
                continue;
              };
              let clean_attrs = std::mem::take(attrs)
                .into_iter()
                .filter(|(k, v)| is_allowed_fragment_attr_pair(k, v))
                .map(|(k, v)| (Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }), Cow::Owned(v)))
                .collect();
              if is_void_tag(canonical_tag) {
                out.push(Html::Element(canonical_tag, clean_attrs, Vec::new()));
              } else {
                let children_start = out.len();
                stack.push(ConvFrame::Finish { tag: canonical_tag, attrs: clean_attrs, children_start });
                stack.extend(std::mem::take(children).into_iter().rev().map(ConvFrame::Enter));
              }
            }
          },
          ConvFrame::Finish { tag, attrs, children_start } => {
            let built = out.split_off(children_start);
            out.push(Html::Element(tag, attrs, built));
          }
        }
      }
      out.pop().unwrap_or(Html::Empty)
    }
  }

  impl IntoHtml for FragmentResponse {
    type Output = Result<Html, SsrError>;
    fn into_html(self) -> Result<Html, SsrError> {
      let body = match self.body {
        FragmentBody::Text(s) => Html::Text(s.into()),
        FragmentBody::Nodes(nodes) => fragment(nodes.into_iter().map(IntoHtml::into_html)),
        FragmentBody::Error(m) => return Err(SsrError::Deferred(m)),
      };
      Ok(if self.head.is_empty() { body } else { fragment([Html::Head(self.head.into_iter().map(IntoHtml::into_html).collect()), body]) })
    }
  }

  fn write_void_elem(out: &mut String, tag: &str, attrs: &[(&str, &str)]) {
    out.extend(["<", tag]);
    for &(k, v) in attrs {
      write_attr(out, k, v);
    }
    out.push('>');
  }

  pub fn render_head_elements(elements: &[HeadElement]) -> String {
    let mut out = String::new();
    for el in elements {
      el.visit(&mut out, write_void_elem, |dst, css| {
        dst.push_str("<style>");
        write_escaped_style(css, dst);
        dst.push_str("</style>");
      });
    }
    out
  }
}
