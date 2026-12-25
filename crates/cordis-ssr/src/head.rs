use crate::{
  error::SsrError,
  html::{Html, document, h},
  http::format_link_header,
  response::{ErrorMode, RenderOptions, ResponseMeta, await_timeout},
  sanitize::lower_ascii,
};
use futures_util::future::{BoxFuture, join_all};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet},
  future::Future,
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

fn find_attr_cow<'a>(attrs: &'a [(Cow<'static, str>, Cow<'static, str>)], name: &str) -> Option<&'a Cow<'static, str>> {
  attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v))
}

fn find_attr<'a>(attrs: &'a [(Cow<'static, str>, Cow<'static, str>)], name: &str) -> Option<&'a str> {
  find_attr_cow(attrs, name).map(Cow::as_ref)
}

fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else { return None };
  let attr = |t| find_attr_cow(attrs, t);
  match lower_ascii(tag, &mut [0; 16])? {
    b"title" => Some(HeadKey::Title),
    b"meta" if attr("charset").is_some() => Some(HeadKey::Charset),
    b"meta" => attr("name")
      .map(|n| HeadKey::MetaName(cow_lower(n.clone())))
      .or_else(|| attr("property").map(|p| HeadKey::MetaProp(cow_lower(p.clone()))))
      .or_else(|| attr("http-equiv").map(|h| HeadKey::MetaHttpEquiv(cow_lower(h.clone())))),
    b"link" => match lower_ascii(attr("rel")?.as_ref(), &mut [0; 16])? {
      b"canonical" => Some(HeadKey::Canonical),
      b"stylesheet" => Some(HeadKey::Stylesheet(attr("href")?.clone())),
      b"modulepreload" => Some(HeadKey::ModulePreload(attr("href")?.clone())),
      b"preload" => Some(HeadKey::Preload(attr("as").map(|a| cow_lower(a.clone())), attr("href")?.clone())),
      _ => None,
    },
    _ => None,
  }
}

fn html_node_to_link_header(node: &Html) -> Option<String> {
  let Html::Element(tag, attrs, _) = node else { return None };
  tag.eq_ignore_ascii_case("link").then(|| format_link_header(find_attr(attrs, "href")?, find_attr(attrs, "rel")?, find_attr(attrs, "as"), find_attr(attrs, "crossorigin"))).flatten()
}

pub(crate) fn collect_link_headers_from_nodes(nodes: &[Html], seen: &mut HashSet<String>, mut on_header: impl FnMut(String)) {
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
                && seen.insert(hdr.clone())
              {
                on_header(hdr);
              }
            }
          }
        }
      }
      _ => {
        if let Some(hdr) = html_node_to_link_header(root)
          && seen.insert(hdr.clone())
        {
          on_header(hdr);
        }
      }
    }
  }
}

const HEAD_SMALL_CAP: usize = 16;

enum HeadKeySetInner {
  Small(Vec<HeadKey>),
  Large(HashSet<HeadKey>),
}

pub(crate) struct HeadKeySet(HeadKeySetInner);

impl Default for HeadKeySet {
  fn default() -> Self {
    Self(HeadKeySetInner::Small(Vec::new()))
  }
}

impl HeadKeySet {
  fn insert(&mut self, k: HeadKey) -> bool {
    match &mut self.0 {
      HeadKeySetInner::Small(v) => {
        if v.iter().any(|ek| ek == &k) {
          return false;
        }
        if v.len() < HEAD_SMALL_CAP {
          v.push(k);
          return true;
        }
        let mut s = HashSet::with_capacity(v.len() * 2);
        for ek in v.drain(..) {
          s.insert(ek);
        }
        let inserted = s.insert(k);
        self.0 = HeadKeySetInner::Large(s);
        inserted
      }
      HeadKeySetInner::Large(s) => s.insert(k),
    }
  }
}

enum HeadIndex {
  Small(Vec<(HeadKey, usize)>),
  Large(HashMap<HeadKey, usize>),
}

impl Default for HeadIndex {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl HeadIndex {
  fn contains_key(&self, k: &HeadKey) -> bool {
    match self {
      Self::Small(v) => v.iter().any(|(ek, _)| ek == k),
      Self::Large(m) => m.contains_key(k),
    }
  }
  fn insert(&mut self, k: HeadKey, idx: usize) {
    match self {
      Self::Small(v) if v.len() < HEAD_SMALL_CAP => v.push((k, idx)),
      Self::Small(v) => {
        let mut m = HashMap::with_capacity(v.len() * 2);
        for (ek, ei) in v.drain(..) {
          m.insert(ek, ei);
        }
        m.insert(k, idx);
        *self = Self::Large(m);
      }
      Self::Large(m) => {
        m.insert(k, idx);
      }
    }
  }
}

#[derive(Default)]
pub(crate) struct HeadCollector(pub(crate) Vec<Html>, HeadIndex);

impl HeadCollector {
  #[inline]
  fn push_leaf(&mut self, n: Html) {
    if self.0.len() >= DEFAULT_MAX_HEAD_ELEMENTS {
      return;
    }
    match head_key(&n) {
      None => self.0.push(n),
      Some(k) if !self.1.contains_key(&k) => {
        self.1.insert(k, self.0.len());
        self.0.push(n);
      }
      Some(_) => {}
    }
  }
  pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    let mut stack: Vec<(usize, Html)> = Vec::new();
    for mut root in items {
      match &mut root {
        Html::Empty => {}
        Html::Fragment(v) | Html::Head(v) => {
          stack.extend(std::mem::take(v).into_iter().rev().map(|c| (1usize, c)));
          while let Some((depth, mut n)) = stack.pop() {
            match &mut n {
              Html::Empty => {}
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
  pub(crate) fn drain_keys(self, em: &mut HeadKeySet, keys: &mut HeadKeySet) -> Vec<Html> {
    self.retain_new(keys, em)
  }
  fn retain_by(mut self, mut keep: impl FnMut(HeadKey) -> bool) -> Vec<Html> {
    let mut drop_idx: Option<Vec<bool>> = None;
    let mut check = |k: HeadKey, i: usize| {
      if !keep(k) {
        drop_idx.get_or_insert_with(|| vec![false; self.0.len()])[i] = true;
      }
    };
    match self.1 {
      HeadIndex::Small(v) => {
        for (k, i) in v {
          check(k, i);
        }
      }
      HeadIndex::Large(m) => {
        for (k, i) in m {
          check(k, i);
        }
      }
    }
    if let Some(drop_idx) = drop_idx {
      let mut it = drop_idx.into_iter();
      self.0.retain(|_| !it.next().unwrap_or(false));
    }
    self.0
  }
  pub(crate) fn filter_emit_once(self, em: &mut HeadKeySet) -> Vec<Html> {
    self.retain_by(|k| !k.emit_once() || em.insert(k))
  }
  pub(crate) fn filter_resolved(node: Html, seen: &mut HeadKeySet, em: &mut HeadKeySet) -> Html {
    let mut hc = Self::default();
    hc.extend([node]);
    let mut kept = hc.retain_new(seen, em);
    match kept.len() {
      0 => Html::Empty,
      1 => kept.pop().unwrap_or(Html::Empty),
      _ => Html::Fragment(kept),
    }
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
  fn wrap(lang: &'static str, info: &PageInfo, extra: Vec<Html>, body: Html) -> Html {
    let mut c = HeadCollector::default();
    c.extend([h("meta").attr("charset", "utf-8"), h("meta").attr("name", "viewport").attr("content", "width=device-width, initial-scale=1"), h("title").text(info.title.clone())]);
    c.extend(extra);
    document(lang, h("head").children(c.0), body)
  }
  pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
    let mut c = HeadCollector::default();
    for e in &self.0 {
      if let HeadHook::Sync(f) = e {
        c.extend(f(info));
      }
    }
    c.0
  }
  /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from synchronous head hooks.
  pub fn collect_link_headers(&self, info: &PageInfo) -> Vec<String> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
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
    Ok(c.0)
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
