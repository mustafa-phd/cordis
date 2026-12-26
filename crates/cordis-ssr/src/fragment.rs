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
      Self::Meta { name: a, content: b } | Self::Link { rel: a, href: b } | Self::PropertyMeta { property: a, content: b } | Self::HttpEquiv { http_equiv: a, content: b } => {
        a.len().saturating_add(b.len())
      }
      Self::Style(s) | Self::Charset(s) => s.len(),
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
use {
  crate::{
    error::SsrError,
    escape::{write_attr, write_escaped_style},
    html::{Attrs, Html, IntoHtml, fragment, style},
    sanitize::{allowlisted_fragment_attr_key, allowlisted_fragment_tag, is_void_tag, visit_safe_head_element},
  },
  cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits},
  serde::de::DeserializeOwned,
  std::{borrow::Cow, prelude::v1::*},
};

#[cfg(feature = "runtime")]
pub fn decode_postcard<T: DeserializeOwned>(b: &[u8], max: usize) -> Result<T, SsrError> {
  decode_postcard_with_limits(b, max, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| SsrError::Codec(e.to_string()))
}

/// Returns `true` if `el` passes strict untrusted-plugin head validation and will be emitted.
#[cfg(feature = "runtime")]
pub fn is_safe_head_element(el: &HeadElement) -> bool {
  let mut emitted = false;
  visit_safe_head_element(el, &mut emitted, |flag, _, _| *flag = true, |flag, _| *flag = true);
  emitted
}

#[cfg(feature = "runtime")]
impl IntoHtml for HeadElement {
  type Output = Html;
  fn into_html(self) -> Html {
    let mut out = Html::Empty;
    visit_safe_head_element(
      &self,
      &mut out,
      |dst, tag, attrs| *dst = Html::Element(tag, attrs.iter().map(|&(k, v)| (Cow::Borrowed(k), Cow::Owned(v.to_owned()))).collect(), Vec::new()),
      |dst, css| *dst = style(css.to_owned()),
    );
    out
  }
}

#[cfg(feature = "runtime")]
#[inline]
fn clean_fragment_attrs(attrs: Vec<(String, String)>) -> Attrs {
  if attrs.is_empty() {
    return Vec::new();
  }
  let mut out = Vec::with_capacity(attrs.len());
  for (k, v) in attrs {
    if let Some(canonical) = allowlisted_fragment_attr_key(&k, &v) {
      let key = match canonical {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }),
      };
      out.push((key, Cow::Owned(v)));
    }
  }
  out
}

#[cfg(feature = "runtime")]
#[cold]
#[inline(never)]
fn html_node_into_html_iter(root: HtmlNode) -> Html {
  enum Frame {
    Enter(HtmlNode),
    Finish(&'static str, Attrs, usize),
  }
  let (mut stack, mut out) = (vec![Frame::Enter(root)], Vec::new());
  while let Some(frame) = stack.pop() {
    match frame {
      Frame::Enter(mut node) => match &mut node {
        HtmlNode::Text(s) => out.push(Html::Text(std::mem::take(s).into())),
        HtmlNode::Element { tag, attrs, children } => {
          let Some(canonical_tag) = allowlisted_fragment_tag(tag) else {
            out.push(Html::Empty);
            continue;
          };
          let clean = clean_fragment_attrs(std::mem::take(attrs));
          if is_void_tag(canonical_tag) {
            out.push(Html::Element(canonical_tag, clean, Vec::new()));
          } else {
            stack.push(Frame::Finish(canonical_tag, clean, out.len()));
            stack.extend(std::mem::take(children).into_iter().rev().map(Frame::Enter));
          }
        }
      },
      Frame::Finish(tag, attrs, start) => {
        let built = out.split_off(start);
        out.push(Html::Element(tag, attrs, built));
      }
    }
  }
  out.pop().unwrap_or(Html::Empty)
}

#[cfg(feature = "runtime")]
fn html_node_into_html_rec(mut node: HtmlNode, depth: usize) -> Html {
  if depth == 0 {
    return html_node_into_html_iter(node);
  }
  match &mut node {
    HtmlNode::Text(s) => Html::Text(std::mem::take(s).into()),
    HtmlNode::Element { tag, attrs, children } => {
      let Some(canonical_tag) = allowlisted_fragment_tag(tag) else { return Html::Empty };
      let clean = clean_fragment_attrs(std::mem::take(attrs));
      let built = if is_void_tag(canonical_tag) { Vec::new() } else { std::mem::take(children).into_iter().map(|c| html_node_into_html_rec(c, depth - 1)).collect() };
      Html::Element(canonical_tag, clean, built)
    }
  }
}

#[cfg(feature = "runtime")]
impl IntoHtml for HtmlNode {
  type Output = Html;
  #[inline]
  fn into_html(self) -> Html {
    html_node_into_html_rec(self, 64)
  }
}

#[cfg(feature = "runtime")]
impl IntoHtml for FragmentResponse {
  type Output = Result<Html, SsrError>;
  fn into_html(self) -> Result<Html, SsrError> {
    let body = match self.body {
      FragmentBody::Text(s) => Html::Text(s.into()),
      FragmentBody::Nodes(nodes) => Html::Fragment(nodes.into_iter().map(|n| html_node_into_html_rec(n, 64)).collect()),
      FragmentBody::Error(m) => return Err(SsrError::Deferred(m)),
    };
    Ok(if self.head.is_empty() { body } else { fragment([Html::Head(self.head.into_iter().map(IntoHtml::into_html).collect()), body]) })
  }
}

#[cfg(feature = "runtime")]
pub fn render_head_elements(elements: &[HeadElement]) -> String {
  let mut out = String::with_capacity(elements.iter().map(|el| el.byte_len().saturating_add(32)).sum());
  for el in elements {
    visit_safe_head_element(
      el,
      &mut out,
      |dst, tag, attrs| {
        dst.push('<');
        dst.push_str(tag);
        for &(k, v) in attrs {
          write_attr(dst, k, v);
        }
        dst.push('>');
      },
      |dst, css| {
        dst.push_str("<style>");
        write_escaped_style(css, dst);
        dst.push_str("</style>");
      },
    );
  }
  out
}
