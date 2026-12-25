use crate::{
  error::SsrError,
  html::{Attrs, Html, document, fragment, h, raw},
  http::format_link_header,
  response::{ErrorMode, RenderOptions, ResponseMeta, await_timeout},
  sanitize::StrSanitizeExt,
};
use futures_util::future::{BoxFuture, join_all};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{HashMap, hash_map::Entry},
  future::Future,
  hash::Hash,
  prelude::v1::*,
};

pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
pub const DEFAULT_MAX_HEAD_ELEMENTS: usize = 256;

#[derive(Clone, PartialEq, Eq, Hash)]
enum HeadKey {
  Title,
  Charset,
  Canonical,
  MetaName(Cow<'static, str>),
  MetaProp(Cow<'static, str>),
  MetaHttpEquiv(Cow<'static, str>),
  Stylesheet(Cow<'static, str>),
  ModulePreload(Cow<'static, str>),
  Preload(Option<Cow<'static, str>>, Cow<'static, str>),
}

impl HeadKey {
  const fn emit_once(&self) -> bool {
    matches!(self, Self::Stylesheet(_) | Self::ModulePreload(_) | Self::Preload(_, _))
  }
}

#[inline]
fn cow_lower(c: Cow<'static, str>) -> Cow<'static, str> {
  if c.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(c.to_ascii_lowercase()) } else { c }
}

fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else { return None };
  let tb = tag.as_bytes();
  match tb.len() {
    4 => match tb[0] | 0x20 {
      b'm' if tb.eq_ignore_ascii_case(b"meta") => {
        let (mut name, mut prop, mut http_equiv) = (None, None, None);
        for (k, v) in attrs {
          let kb = k.as_bytes();
          match kb.len() {
            7 if kb.eq_ignore_ascii_case(b"charset") => return Some(HeadKey::Charset),
            4 if name.is_none() && kb.eq_ignore_ascii_case(b"name") => name = Some(v),
            8 if prop.is_none() && kb.eq_ignore_ascii_case(b"property") => prop = Some(v),
            10 if http_equiv.is_none() && kb.eq_ignore_ascii_case(b"http-equiv") => http_equiv = Some(v),
            _ => {}
          }
        }
        name
          .map(|n| HeadKey::MetaName(cow_lower(n.clone())))
          .or_else(|| prop.map(|p| HeadKey::MetaProp(cow_lower(p.clone()))))
          .or_else(|| http_equiv.map(|h| HeadKey::MetaHttpEquiv(cow_lower(h.clone()))))
      }
      b'l' if tb.eq_ignore_ascii_case(b"link") => {
        let (mut rel, mut href, mut as_attr) = (None, None, None);
        for (k, v) in attrs {
          let kb = k.as_bytes();
          match kb.len() {
            3 if rel.is_none() && kb.eq_ignore_ascii_case(b"rel") => rel = Some(v),
            4 if href.is_none() && kb.eq_ignore_ascii_case(b"href") => href = Some(v),
            2 if as_attr.is_none() && kb.eq_ignore_ascii_case(b"as") => as_attr = Some(v),
            _ => {}
          }
        }
        let rel = rel?;
        match rel.as_ref().lower_ascii(&mut [0; 16])? {
          b"canonical" => Some(HeadKey::Canonical),
          b"stylesheet" => Some(HeadKey::Stylesheet(href?.clone())),
          b"modulepreload" => Some(HeadKey::ModulePreload(href?.clone())),
          b"preload" => Some(HeadKey::Preload(as_attr.map(|a| cow_lower(a.clone())), href?.clone())),
          _ => None,
        }
      }
      _ => None,
    },
    5 if (tb[0] | 0x20) == b't' && tb.eq_ignore_ascii_case(b"title") => Some(HeadKey::Title),
    _ => None,
  }
}

fn html_node_to_link_header(node: &Html) -> Option<String> {
  let Html::Element(tag, attrs, _) = node else { return None };
  if !tag.eq_ignore_ascii_case("link") {
    return None;
  }
  let (mut href, mut rel, mut as_attr, mut crossorigin) = (None, None, None, None);
  for (k, v) in attrs {
    let kb = k.as_bytes();
    match kb.len() {
      2 if as_attr.is_none() && kb.eq_ignore_ascii_case(b"as") => as_attr = Some(v.as_ref()),
      3 if rel.is_none() && kb.eq_ignore_ascii_case(b"rel") => rel = Some(v.as_ref()),
      4 if href.is_none() && kb.eq_ignore_ascii_case(b"href") => href = Some(v.as_ref()),
      11 if crossorigin.is_none() && kb.eq_ignore_ascii_case(b"crossorigin") => crossorigin = Some(v.as_ref()),
      _ => {}
    }
  }
  format_link_header(href?, rel?, as_attr, crossorigin)
}

#[derive(Default)]
pub(crate) struct SmallStringSet(SmallMap<String, ()>);

impl SmallStringSet {
  #[inline]
  fn contains(&self, s: &str) -> bool {
    match &self.0 {
      SmallMap::Small(entries) => entries.iter().any(|(ek, _)| ek.as_str() == s),
      SmallMap::Large(m) => m.contains_key(s),
    }
  }
  #[inline]
  fn insert(&mut self, s: String) -> bool {
    self.0.insert_if_absent(s, ())
  }
}

pub(crate) fn collect_link_headers_from_nodes(nodes: &[Html], seen: &mut SmallStringSet, mut on_header: impl FnMut(String)) {
  let mut stack: Vec<(usize, &Html)> = Vec::new();
  for root in nodes {
    match root {
      Html::Fragment(v) | Html::Head(v) => {
        stack.extend(v.iter().rev().map(|c| (1usize, c)));
        while let Some((depth, node)) = stack.pop() {
          match node {
            Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(v.iter().rev().map(|c| (depth + 1, c))),
            _ => {
              if let Some(hdr) = html_node_to_link_header(node)
                && !seen.contains(&hdr)
              {
                seen.insert(hdr.clone());
                on_header(hdr);
              }
            }
          }
        }
      }
      _ => {
        if let Some(hdr) = html_node_to_link_header(root)
          && !seen.contains(&hdr)
        {
          seen.insert(hdr.clone());
          on_header(hdr);
        }
      }
    }
  }
}

const HEAD_SMALL_CAP: usize = 16;

enum SmallMap<K, V> {
  Small(Vec<(K, V)>),
  Large(HashMap<K, V>),
}

impl<K, V> Default for SmallMap<K, V> {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl<K: Eq + Hash, V> SmallMap<K, V> {
  fn get(&self, k: &K) -> Option<&V> {
    match self {
      Self::Small(entries) => entries.iter().find_map(|(ek, ev)| (ek == k).then_some(ev)),
      Self::Large(m) => m.get(k),
    }
  }
  fn insert_if_absent(&mut self, k: K, v: V) -> bool {
    match self {
      Self::Small(entries) => {
        if entries.iter().any(|(ek, _)| ek == &k) {
          return false;
        }
        if entries.len() < HEAD_SMALL_CAP {
          entries.push((k, v));
          return true;
        }
        let mut m = HashMap::with_capacity(entries.len() * 2);
        for (ek, ev) in entries.drain(..) {
          m.insert(ek, ev);
        }
        m.insert(k, v);
        *self = Self::Large(m);
        true
      }
      Self::Large(m) => match m.entry(k) {
        Entry::Occupied(_) => false,
        Entry::Vacant(e) => {
          e.insert(v);
          true
        }
      },
    }
  }
  fn for_each(self, mut f: impl FnMut(K, V)) {
    match self {
      Self::Small(entries) => {
        for (k, v) in entries {
          f(k, v);
        }
      }
      Self::Large(m) => {
        for (k, v) in m {
          f(k, v);
        }
      }
    }
  }
}

#[derive(Default)]
pub(crate) struct AttrCollector {
  entries: Attrs,
  index: SmallMap<Cow<'static, str>, usize>,
}

pub(crate) trait AttrCollectorOps {
  fn is_empty(&self) -> bool;
  fn as_slice(&self) -> &[(Cow<'static, str>, Cow<'static, str>)];
  fn into_attrs(self) -> Attrs;
  fn push(&mut self, k: Cow<'static, str>, v: Cow<'static, str>);
  fn extend_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>);
}

impl AttrCollectorOps for AttrCollector {
  #[inline]
  fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  #[inline]
  fn as_slice(&self) -> &[(Cow<'static, str>, Cow<'static, str>)] {
    &self.entries
  }
  #[inline]
  fn into_attrs(self) -> Attrs {
    self.entries
  }
  fn push(&mut self, k: Cow<'static, str>, v: Cow<'static, str>) {
    let key = cow_lower(k);
    if let Some(&idx) = self.index.get(&key) {
      if key.as_ref() == "class" {
        if !v.is_empty() {
          let cur = &mut self.entries[idx].1;
          if cur.is_empty() {
            *cur = v;
          } else {
            let s = cur.to_mut();
            s.push(' ');
            s.push_str(&v);
          }
        }
      } else {
        self.entries[idx].1 = v;
      }
      return;
    }
    if self.entries.len() >= DEFAULT_MAX_HEAD_ELEMENTS {
      return;
    }
    let idx = self.entries.len();
    self.index.insert_if_absent(key.clone(), idx);
    self.entries.push((key, v));
  }
  fn extend_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>) {
    for (k, v) in attrs {
      self.push(k, v);
    }
  }
}

#[derive(Default)]
pub(crate) struct HeadKeySet(SmallMap<HeadKey, ()>);

impl HeadKeySet {
  fn insert(&mut self, k: HeadKey) -> bool {
    self.0.insert_if_absent(k, ())
  }
}

#[derive(Default)]
pub(crate) struct HeadCollector {
  nodes: Vec<Html>,
  keys: SmallMap<HeadKey, usize>,
  html_attrs: AttrCollector,
  body_attrs: AttrCollector,
}

pub(crate) trait HeadCollectorOps {
  fn into_nodes(self) -> Vec<Html>;
  fn take_nodes(&mut self) -> Vec<Html>;
  fn extend_html_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>);
  fn extend_body_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>);
  fn extend(&mut self, items: impl IntoIterator<Item = Html>);
  fn take_root_attrs(&mut self) -> (AttrCollector, AttrCollector);
  fn drain_keys(self, em: &mut HeadKeySet, keys: &mut HeadKeySet) -> Vec<Html>;
  fn record_keys(self, em: &mut HeadKeySet, keys: &mut HeadKeySet);
  fn filter_emit_once(self, em: &mut HeadKeySet) -> Vec<Html>;
  fn filter_resolved(node: Html, seen: &mut HeadKeySet, em: &mut HeadKeySet) -> Html;
}

impl HeadCollectorOps for HeadCollector {
  #[inline]
  fn into_nodes(self) -> Vec<Html> {
    self.nodes
  }
  #[inline]
  fn take_nodes(&mut self) -> Vec<Html> {
    std::mem::take(&mut self.nodes)
  }
  #[inline]
  fn extend_html_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>) {
    self.html_attrs.extend_attrs(attrs);
  }
  #[inline]
  fn extend_body_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>) {
    self.body_attrs.extend_attrs(attrs);
  }
  fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    let mut stack: Vec<(usize, Html)> = Vec::new();
    for mut root in items {
      match &mut root {
        Html::Empty => {}
        Html::HtmlAttrs(a) => self.html_attrs.extend_attrs(std::mem::take(a)),
        Html::BodyAttrs(a) => self.body_attrs.extend_attrs(std::mem::take(a)),
        Html::Fragment(v) | Html::Head(v) => {
          stack.extend(std::mem::take(v).into_iter().rev().map(|c| (1usize, c)));
          while let Some((depth, mut n)) = stack.pop() {
            match &mut n {
              Html::Empty => {}
              Html::HtmlAttrs(a) => self.html_attrs.extend_attrs(std::mem::take(a)),
              Html::BodyAttrs(a) => self.body_attrs.extend_attrs(std::mem::take(a)),
              Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(std::mem::take(v).into_iter().rev().map(|c| (depth + 1, c))),
              Html::Fragment(_) | Html::Head(_) => {}
              _ => self.push_leaf(n),
            }
          }
        }
        _ => self.push_leaf(root),
      }
    }
  }
  fn take_root_attrs(&mut self) -> (AttrCollector, AttrCollector) {
    (std::mem::take(&mut self.html_attrs), std::mem::take(&mut self.body_attrs))
  }
  fn drain_keys(self, em: &mut HeadKeySet, keys: &mut HeadKeySet) -> Vec<Html> {
    self.retain_new(keys, em)
  }
  fn record_keys(self, em: &mut HeadKeySet, keys: &mut HeadKeySet) {
    self.keys.for_each(|k, _| {
      if keys.insert(k.clone()) && k.emit_once() {
        em.insert(k);
      }
    });
  }
  fn filter_emit_once(self, em: &mut HeadKeySet) -> Vec<Html> {
    self.retain_by(|k| !k.emit_once() || em.insert(k))
  }
  fn filter_resolved(node: Html, seen: &mut HeadKeySet, em: &mut HeadKeySet) -> Html {
    let mut hc = Self::default();
    hc.extend([node]);
    let (html_attrs, body_attrs) = hc.take_root_attrs();
    let mut kept = hc.retain_new(seen, em);
    if !html_attrs.is_empty() {
      kept.push(Html::HtmlAttrs(html_attrs.into_attrs()));
    }
    if !body_attrs.is_empty() {
      kept.push(Html::BodyAttrs(body_attrs.into_attrs()));
    }
    match kept.len() {
      0 => Html::Empty,
      1 => kept.pop().unwrap_or(Html::Empty),
      _ => Html::Fragment(kept),
    }
  }
}

impl HeadCollector {
  #[inline]
  fn push_leaf(&mut self, n: Html) {
    if self.nodes.len() >= DEFAULT_MAX_HEAD_ELEMENTS {
      return;
    }
    match head_key(&n) {
      None => self.nodes.push(n),
      Some(k) => {
        if self.keys.insert_if_absent(k, self.nodes.len()) {
          self.nodes.push(n);
        }
      }
    }
  }
  fn into_nodes_with_root_attrs(mut self) -> Vec<Html> {
    if !self.html_attrs.is_empty() {
      self.nodes.push(Html::HtmlAttrs(self.html_attrs.into_attrs()));
    }
    if !self.body_attrs.is_empty() {
      self.nodes.push(Html::BodyAttrs(self.body_attrs.into_attrs()));
    }
    self.nodes
  }
  fn retain_new(self, seen: &mut HeadKeySet, em: &mut HeadKeySet) -> Vec<Html> {
    self.retain_by(|k| {
      if !seen.insert(k.clone()) {
        return false;
      }
      if k.emit_once() {
        em.insert(k);
      }
      true
    })
  }
  fn retain_by(mut self, mut keep: impl FnMut(HeadKey) -> bool) -> Vec<Html> {
    let mut drop_idx: Option<Vec<bool>> = None;
    self.keys.for_each(|k, i| {
      if !keep(k) {
        drop_idx.get_or_insert_with(|| vec![false; self.nodes.len()])[i] = true;
      }
    });
    if let Some(drop_idx) = drop_idx {
      let mut it = drop_idx.into_iter();
      self.nodes.retain(|_| !it.next().unwrap_or(false));
    }
    self.nodes
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInfo {
  pub path: String,
  pub title: String,
  #[serde(skip)]
  pub response: ResponseMeta,
}

impl PageInfo {
  pub fn new(p: impl Into<String>, t: impl Into<String>) -> Self {
    Self { path: p.into(), title: t.into(), response: ResponseMeta::new() }
  }
  pub fn with_response_meta(mut self, response: ResponseMeta) -> Self {
    self.response = response;
    self
  }
}

type SyncHook = Box<dyn Fn(&PageInfo) -> Vec<Html> + Send + Sync>;
type AsyncHook = Box<dyn Fn(&PageInfo) -> BoxFuture<'static, Vec<Html>> + Send + Sync>;

enum HeadHook {
  Sync(SyncHook),
  Async(AsyncHook),
}

#[derive(Default)]
pub struct RenderHead(Vec<HeadHook>);

impl RenderHead {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register_fn(&mut self, f: impl Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static) -> &mut Self {
    self.0.push(HeadHook::Sync(Box::new(f)));
    self
  }
  pub fn register_async_fn<Fut: Future<Output = Vec<Html>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.0.push(HeadHook::Async(Box::new(move |info| Box::pin(f(info)))));
    self
  }
  fn wrap(lang: &'static str, info: &PageInfo, extra: Vec<Html>, mut body: Html) -> Html {
    let mut c = HeadCollector::default();
    c.extend([h("meta").attr("charset", "utf-8"), h("meta").attr("name", "viewport").attr("content", "width=device-width, initial-scale=1"), h("title").text(info.title.clone())]);
    c.extend(extra);
    if c.html_attrs.is_empty() && c.body_attrs.is_empty() {
      return document(lang, h("head").children(c.nodes), body);
    }
    let mut html_merged = AttrCollector::default();
    html_merged.push(Cow::Borrowed("lang"), Cow::Borrowed(lang));
    html_merged.extend_attrs(c.html_attrs.into_attrs());
    let body_node = if c.body_attrs.is_empty() {
      body
    } else if let Html::Element(tag, ref mut attrs, _) = body
      && tag.eq_ignore_ascii_case("body")
    {
      let mut merged = AttrCollector::default();
      merged.extend_attrs(std::mem::take(attrs));
      merged.extend_attrs(c.body_attrs.into_attrs());
      *attrs = merged.into_attrs();
      body
    } else {
      Html::Fragment(vec![Html::BodyAttrs(c.body_attrs.into_attrs()), body])
    };
    fragment([raw("<!doctype html>"), Html::Element("html", html_merged.into_attrs(), vec![h("head").children(c.nodes), body_node])])
  }
  pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
    let mut c = HeadCollector::default();
    for e in &self.0 {
      if let HeadHook::Sync(f) = e {
        c.extend(f(info));
      }
    }
    c.into_nodes_with_root_attrs()
  }
  /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from synchronous head hooks.
  pub fn collect_link_headers(&self, info: &PageInfo) -> Vec<String> {
    let (mut seen, mut out) = (SmallStringSet::default(), Vec::new());
    collect_link_headers_from_nodes(&self.collect(info), &mut seen, |hdr| out.push(hdr));
    out
  }
  pub async fn collect_async_with_options(&self, info: &PageInfo, opts: &RenderOptions) -> Result<Vec<Html>, SsrError> {
    let futs: Vec<_> = self
      .0
      .iter()
      .enumerate()
      .filter_map(|(i, e)| match e {
        HeadHook::Async(h) => {
          let fut = h(info);
          Some(await_timeout(async move { Ok(fut.await) }, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64))
        }
        HeadHook::Sync(_) => None,
      })
      .collect();
    if futs.is_empty() {
      return Ok(self.collect(info));
    }
    let mut resolved = join_all(futs).await.into_iter();
    let mut c = HeadCollector::default();
    for e in &self.0 {
      match e {
        HeadHook::Sync(f) => c.extend(f(info)),
        HeadHook::Async(_) => match resolved.next() {
          Some(Ok(nodes)) => c.extend(nodes),
          Some(Err(e)) if opts.error_mode == ErrorMode::Strict => return Err(e),
          Some(Err(_)) | None => {}
        },
      }
    }
    Ok(c.into_nodes_with_root_attrs())
  }
  pub async fn collect_async(&self, info: &PageInfo) -> Vec<Html> {
    self.collect_async_with_options(info, &RenderOptions::default()).await.unwrap_or_default()
  }
  pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect(info), body)
  }
  pub async fn document_async_with_options(&self, lang: &'static str, info: &PageInfo, body: Html, opts: &RenderOptions) -> Result<Html, SsrError> {
    Ok(Self::wrap(lang, info, self.collect_async_with_options(info, opts).await?, body))
  }
  pub async fn document_async(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect_async(info).await, body)
  }
}
