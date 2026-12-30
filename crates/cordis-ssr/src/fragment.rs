use crate::http::{format_link_header, is_same_origin_path};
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
  StyleBlock { css: String, precedence: Option<String>, key: Option<String> },
  Stylesheet { href: String, precedence: Option<String> },
}
impl HeadElement {
  pub fn byte_len(&self) -> usize {
    match self {
      Self::Meta { name: a, content: b } | Self::Link { rel: a, href: b } | Self::PropertyMeta { property: a, content: b } | Self::HttpEquiv { http_equiv: a, content: b } => {
        a.len().saturating_add(b.len())
      }
      Self::Style(s) | Self::Charset(s) => s.len(),
      Self::Preload { href, as_type, crossorigin } => href.len().saturating_add(as_type.len()).saturating_add(crossorigin.as_deref().map_or(0, str::len)),
      Self::StyleBlock { css, precedence, key } => css.len().saturating_add(precedence.as_deref().map_or(0, str::len)).saturating_add(key.as_deref().map_or(0, str::len)),
      Self::Stylesheet { href, precedence } => href.len().saturating_add(precedence.as_deref().map_or(0, str::len)),
    }
  }
  /// Formats this head element as an RFC 8288 HTTP `Link` preload header value when applicable and safe.
  pub fn to_link_header(&self) -> Option<String> {
    match self {
      Self::Link { rel, href } => is_same_origin_path(href.trim()).then(|| format_link_header(href, rel, None, None)).flatten(),
      Self::Preload { href, as_type, crossorigin } => format_link_header(href, "preload", Some(as_type), crossorigin.as_deref()),
      Self::Stylesheet { href, .. } => format_link_header(href, "stylesheet", None, None),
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
mod runtime {
  use super::*;
  use crate::{
    error::SsrError,
    escape::{write_attr, write_escaped_style},
    html::{Attrs, Html, IntoHtml, fragment, style},
    sanitize::{is_void_tag, sanitize_fragment_element, visit_safe_head_element},
  };
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
  use serde::de::DeserializeOwned;
  use std::{borrow::Cow, prelude::v1::*};
  pub fn decode_postcard<T: DeserializeOwned>(b: &[u8], max: usize) -> Result<T, SsrError> {
    decode_postcard_with_limits(b, max, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| SsrError::Codec(e.to_string()))
  }
  /// Returns `true` if `el` passes strict untrusted-plugin head validation and will be emitted.
  pub fn is_safe_head_element(el: &HeadElement) -> bool {
    let mut emitted = false;
    visit_safe_head_element(el, &mut emitted, |flag, _, _| *flag = true, |flag, _, _, _| *flag = true);
    emitted
  }
  impl IntoHtml for HeadElement {
    type Output = Html;
    fn into_html(self) -> Html {
      let mut out = Html::Empty;
      visit_safe_head_element(
        &self,
        &mut out,
        |dst, tag, attrs| *dst = Html::Element(tag, attrs.iter().map(|&(k, v)| (Cow::Borrowed(k), Cow::Owned(v.to_owned()))).collect(), Vec::new()),
        |dst, css, prec, key| {
          let mut node = style(css.to_owned());
          if let Some(p) = prec {
            node = node.attr("data-cordis-p", p.to_owned());
          }
          if let Some(k) = key {
            node = node.attr("data-cordis-sk", k.to_owned());
          }
          *dst = node;
        },
      );
      out
    }
  }
  fn lower_html_node_step(mut node: HtmlNode) -> Result<Html, (&'static str, Attrs, Vec<HtmlNode>)> {
    match &mut node {
      HtmlNode::Text(s) => Ok(Html::Text(std::mem::take(s).into())),
      HtmlNode::Element { tag, attrs, children } => match sanitize_fragment_element(tag, std::mem::take(attrs)) {
        None => Ok(Html::Empty),
        Some((ctag, clean)) if is_void_tag(ctag) => Ok(Html::Element(ctag, clean, Vec::new())),
        Some((ctag, clean)) => Err((ctag, clean, std::mem::take(children))),
      },
    }
  }
  #[cold]
  #[inline(never)]
  fn html_node_into_html_iter(root: HtmlNode) -> Html {
    let (mut stack, mut out) = (vec![Ok(root)], Vec::new());
    while let Some(frame) = stack.pop() {
      match frame {
        Ok(node) => match lower_html_node_step(node) {
          Ok(html) => out.push(html),
          Err((tag, clean, children)) => {
            stack.push(Err((tag, clean, out.len())));
            stack.extend(children.into_iter().rev().map(Ok));
          }
        },
        Err((tag, attrs, start)) => {
          let built = out.split_off(start);
          out.push(Html::Element(tag, attrs, built));
        }
      }
    }
    out.pop().unwrap_or(Html::Empty)
  }
  fn html_node_into_html_rec(node: HtmlNode, depth: usize) -> Html {
    if depth == 0 {
      return html_node_into_html_iter(node);
    }
    match lower_html_node_step(node) {
      Ok(html) => html,
      Err((tag, clean, children)) => Html::Element(tag, clean, children.into_iter().map(|c| html_node_into_html_rec(c, depth - 1)).collect()),
    }
  }
  impl IntoHtml for HtmlNode {
    type Output = Html;
    #[inline]
    fn into_html(self) -> Html {
      html_node_into_html_rec(self, 64)
    }
  }
  impl IntoHtml for FragmentResponse {
    type Output = Result<Html, SsrError>;
    fn into_html(self) -> Result<Html, SsrError> {
      let body = match self.body {
        FragmentBody::Text(s) => Html::Text(s.into()),
        FragmentBody::Nodes(nodes) => Html::Fragment(nodes.into_iter().map(|n| html_node_into_html_rec(n, 64)).collect()),
        FragmentBody::Error(m) => return Err(SsrError::from(m)),
      };
      Ok(if self.head.is_empty() { body } else { fragment([Html::Head(self.head.into_iter().map(IntoHtml::into_html).collect()), body]) })
    }
  }
  pub fn render_head_elements(elements: &[HeadElement]) -> String {
    let mut out = String::with_capacity(elements.iter().map(|el| el.byte_len().saturating_add(32)).sum());
    for el in elements {
      visit_safe_head_element(
        el,
        &mut out,
        |dst, tag, attrs| {
          dst.extend(["<", tag]);
          attrs.iter().for_each(|&(k, v)| write_attr(dst, k, v));
          dst.push('>');
        },
        |dst, css, prec, key| {
          dst.push_str("<style");
          if let Some(p) = prec {
            write_attr(dst, "data-cordis-p", p);
          }
          if let Some(k) = key {
            write_attr(dst, "data-cordis-sk", k);
          }
          dst.push('>');
          write_escaped_style(css, dst);
          dst.push_str("</style>");
        },
      );
    }
    out
  }
}
#[cfg(feature = "runtime")]
pub use runtime::{decode_postcard, is_safe_head_element, render_head_elements};
