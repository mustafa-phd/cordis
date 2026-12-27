use crate::{
  error::SsrError,
  html::{Attrs, Html, document, fragment, h, raw},
  http::format_link_header,
  response::{AbortSignal, ErrorMode, RenderOptions, ResponseMeta, await_timeout},
};
use cordis_integrity::InlineMap;
use futures_util::future::{BoxFuture, join_all};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, future::Future, hash::Hash, prelude::v1::*, sync::Arc};

pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
pub const DEFAULT_MAX_HEAD_ELEMENTS: usize = 256;
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum HeadKey {
  Title,
  Charset,
  Canonical,
  MetaName(Cow<'static, str>),
  MetaProp(Cow<'static, str>),
  MetaHttpEquiv(Cow<'static, str>),
  Stylesheet(Cow<'static, str>),
  ModulePreload(Cow<'static, str>),
  Preload(Box<(Option<Cow<'static, str>>, Cow<'static, str>)>),
}
fn cow_lower(c: Cow<'static, str>) -> Cow<'static, str> {
  if c.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(c.to_ascii_lowercase()) } else { c }
}
fn find_attr<'a>(attrs: &'a Attrs, target: &str) -> Option<&'a Cow<'static, str>> {
  attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(target)).map(|(_, v)| v)
}
fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else { return None };
  if tag.eq_ignore_ascii_case("title") {
    return Some(HeadKey::Title);
  }
  if tag.eq_ignore_ascii_case("meta") {
    let (mut name, mut prop, mut http_equiv) = (None, None, None);
    for (k, v) in attrs {
      match k.len() {
        7 if k.eq_ignore_ascii_case("charset") => return Some(HeadKey::Charset),
        4 if name.is_none() && k.eq_ignore_ascii_case("name") => name = Some(v),
        8 if prop.is_none() && k.eq_ignore_ascii_case("property") => prop = Some(v),
        10 if http_equiv.is_none() && k.eq_ignore_ascii_case("http-equiv") => http_equiv = Some(v),
        _ => {}
      }
    }
    return name
      .map(|n| HeadKey::MetaName(cow_lower(n.clone())))
      .or_else(|| prop.map(|p| HeadKey::MetaProp(cow_lower(p.clone()))))
      .or_else(|| http_equiv.map(|h| HeadKey::MetaHttpEquiv(cow_lower(h.clone()))));
  }
  if tag.eq_ignore_ascii_case("link") {
    let rel = find_attr(attrs, "rel")?;
    let href = || find_attr(attrs, "href").cloned();
    return match rel.len() {
      7 if rel.eq_ignore_ascii_case("preload") => Some(HeadKey::Preload(Box::new((find_attr(attrs, "as").map(|a| cow_lower(a.clone())), href()?)))),
      9 if rel.eq_ignore_ascii_case("canonical") => Some(HeadKey::Canonical),
      10 if rel.eq_ignore_ascii_case("stylesheet") => Some(HeadKey::Stylesheet(href()?)),
      13 if rel.eq_ignore_ascii_case("modulepreload") => Some(HeadKey::ModulePreload(href()?)),
      _ => None,
    };
  }
  None
}
pub(crate) struct InlineSet<K>(Option<Box<InlineMap<K, ()>>>);
impl<K> Default for InlineSet<K> {
  fn default() -> Self {
    Self(None)
  }
}
impl<K: Eq + Hash> InlineSet<K> {
  #[inline]
  pub(crate) fn insert(&mut self, k: K) -> bool {
    self.0.get_or_insert_with(Default::default).insert_if_absent(k, ())
  }
}
pub(crate) type SmallStringSet = InlineSet<String>;
pub(crate) type HeadKeySet = InlineSet<HeadKey>;
pub(crate) fn collect_link_headers_from_nodes(nodes: &[Html], seen: &mut SmallStringSet, mut on_header: impl FnMut(String)) {
  let mut emit = |node: &Html| {
    if let Html::Element(tag, attrs, _) = node
      && tag.eq_ignore_ascii_case("link")
      && let (Some(href), Some(rel)) = (find_attr(attrs, "href"), find_attr(attrs, "rel"))
      && let Some(hdr) = format_link_header(href, rel, find_attr(attrs, "as").map(Cow::as_ref), find_attr(attrs, "crossorigin").map(Cow::as_ref))
      && seen.insert(hdr.clone())
    {
      on_header(hdr);
    }
  };
  let mut stack: Vec<(usize, &Html)> = Vec::new();
  for root in nodes {
    match root {
      Html::Fragment(v) | Html::Head(v) => {
        stack.extend(v.iter().rev().map(|c| (1usize, c)));
        while let Some((depth, node)) = stack.pop() {
          match node {
            Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(v.iter().rev().map(|c| (depth + 1, c))),
            _ => emit(node),
          }
        }
      }
      _ => emit(root),
    }
  }
}
#[derive(Default)]
pub(crate) struct AttrCollector {
  pub(crate) entries: Attrs,
  index: Option<Box<InlineMap<Cow<'static, str>, usize>>>,
}
impl AttrCollector {
  #[inline]
  pub(crate) fn find_index(&self, name: &str) -> Option<usize> {
    let map = self.index.as_deref()?;
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
      return map.get(name).copied();
    }
    let mut buf = [0u8; 64];
    if name.len() <= 64 {
      buf.iter_mut().zip(name.as_bytes()).for_each(|(dst, &b)| *dst = b.to_ascii_lowercase());
      if let Ok(low) = std::str::from_utf8(&buf[..name.len()]) {
        return map.get(low).copied();
      }
    }
    map.get(name.to_ascii_lowercase().as_str()).copied()
  }
  pub(crate) fn push_capped(&mut self, k: Cow<'static, str>, v: Cow<'static, str>, max_len: usize) {
    let key = cow_lower(k);
    if let Some(&idx) = self.index.as_deref().and_then(|m| m.get(&key)) {
      if key.as_ref() == "class" {
        if !v.is_empty() {
          let cur = &mut self.entries[idx].1;
          if cur.is_empty() { *cur = v } else { cur.to_mut().extend([" ", &*v]) }
        }
      } else {
        self.entries[idx].1 = v;
      }
      return;
    }
    if self.entries.len() < max_len {
      let idx = self.entries.len();
      self.index.get_or_insert_with(Default::default).insert_if_absent(key.clone(), idx);
      self.entries.push((key, v));
    }
  }
  pub(crate) fn extend_attrs(&mut self, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>) {
    attrs.into_iter().for_each(|(k, v)| self.push_capped(k, v, DEFAULT_MAX_HEAD_ELEMENTS));
  }
}
#[derive(Default)]
pub(crate) struct HeadCollector {
  pub(crate) nodes: Vec<Html>,
  pub(crate) keys: Option<Box<InlineMap<HeadKey, usize>>>,
  root_attrs: [AttrCollector; 2],
}
impl HeadCollector {
  pub(crate) fn extend_root_attrs(&mut self, is_body: bool, attrs: impl IntoIterator<Item = (Cow<'static, str>, Cow<'static, str>)>) {
    self.root_attrs[usize::from(is_body)].extend_attrs(attrs);
  }
  fn push_or_descend(&mut self, mut n: Html, depth: usize, stack: &mut Vec<(usize, Html)>) {
    match &mut n {
      Html::Empty => {}
      Html::HtmlAttrs(a) => self.root_attrs[0].extend_attrs(std::mem::take(a)),
      Html::BodyAttrs(a) => self.root_attrs[1].extend_attrs(std::mem::take(a)),
      Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(std::mem::take(v).into_iter().rev().map(|c| (depth + 1, c))),
      Html::Fragment(_) | Html::Head(_) => {}
      _ => {
        if self.nodes.len() < DEFAULT_MAX_HEAD_ELEMENTS && head_key(&n).is_none_or(|k| self.keys.get_or_insert_with(Default::default).insert_if_absent(k, self.nodes.len())) {
          self.nodes.push(n);
        }
      }
    }
  }
  pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    let mut stack = Vec::new();
    for root in items {
      self.push_or_descend(root, 0, &mut stack);
      while let Some((depth, n)) = stack.pop() {
        self.push_or_descend(n, depth, &mut stack);
      }
    }
  }
  pub(crate) fn take_root_attrs(&mut self) -> [AttrCollector; 2] {
    std::mem::take(&mut self.root_attrs)
  }
  pub(crate) fn drain_keys(mut self, seen: &mut HeadKeySet) -> Vec<Html> {
    if let Some(map) = self.keys {
      let mut drop_idx: Option<Vec<bool>> = None;
      map.for_each(|k, i| {
        if !seen.insert(k) {
          drop_idx.get_or_insert_with(|| vec![false; self.nodes.len()])[i] = true
        }
      });
      if let Some(drop_idx) = drop_idx {
        let mut it = drop_idx.into_iter();
        self.nodes.retain(|_| !it.next().unwrap_or(false));
      }
    }
    self.nodes
  }
  fn push_root_attrs(dst: &mut Vec<Html>, [ha, ba]: [AttrCollector; 2]) {
    if !ha.entries.is_empty() {
      dst.push(Html::HtmlAttrs(ha.entries));
    }
    if !ba.entries.is_empty() {
      dst.push(Html::BodyAttrs(ba.entries));
    }
  }
  pub(crate) fn filter_resolved(node: Html, seen: &mut HeadKeySet) -> Html {
    let mut hc = Self::default();
    hc.extend([node]);
    let attrs = hc.take_root_attrs();
    let mut kept = hc.drain_keys(seen);
    Self::push_root_attrs(&mut kept, attrs);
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
type SyncHeadFn = Box<dyn Fn(&PageInfo) -> Vec<Html> + Send + Sync>;
type AsyncHeadFn = Box<dyn Fn(&PageInfo) -> BoxFuture<'static, Vec<Html>> + Send + Sync>;
enum HeadHook {
  Sync(SyncHeadFn),
  Async(AsyncHeadFn),
}
type ActivePred = Option<Arc<dyn Fn() -> bool + Send + Sync>>;
#[derive(Default)]
pub struct RenderHead(Vec<(HeadHook, ActivePred)>);
impl RenderHead {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  pub fn has_active_hooks(&self) -> bool {
    self.0.iter().any(|(_, a)| a.as_ref().is_none_or(|p| p()))
  }
  pub fn register_fn(&mut self, f: impl Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static) -> &mut Self {
    self.0.push((HeadHook::Sync(Box::new(f)), None));
    self
  }
  pub fn register_async_fn<Fut: Future<Output = Vec<Html>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.0.push((HeadHook::Async(Box::new(move |info| Box::pin(f(info)))), None));
    self
  }
  pub fn register_async_fn_when<P: Fn() -> bool + Send + Sync + 'static, Fut: Future<Output = Vec<Html>> + Send + 'static>(
    &mut self, active: P, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static,
  ) -> &mut Self {
    self.0.push((HeadHook::Async(Box::new(move |info| Box::pin(f(info)))), Some(Arc::new(active))));
    self
  }
  fn wrap(lang: &'static str, info: &PageInfo, extra: Vec<Html>, mut body: Html) -> Html {
    let mut c = HeadCollector::default();
    c.extend([h("meta").attr("charset", "utf-8"), h("meta").attr("name", "viewport").attr("content", "width=device-width, initial-scale=1"), h("title").text(info.title.clone())]);
    c.extend(extra);
    let [ha, ba] = c.root_attrs;
    if ha.entries.is_empty() && ba.entries.is_empty() {
      return document(lang, h("head").children(c.nodes), body);
    }
    let mut html_merged = AttrCollector::default();
    html_merged.extend_attrs([(Cow::Borrowed("lang"), Cow::Borrowed(lang))].into_iter().chain(ha.entries));
    let body_node = if ba.entries.is_empty() {
      body
    } else if let Html::Element(tag, ref mut attrs, _) = body
      && tag.eq_ignore_ascii_case("body")
    {
      let mut merged = AttrCollector::default();
      merged.extend_attrs(std::mem::take(attrs).into_iter().chain(ba.entries));
      *attrs = merged.entries;
      body
    } else {
      Html::Fragment(vec![Html::BodyAttrs(ba.entries), body])
    };
    fragment([raw("<!doctype html>"), Html::Element("html", html_merged.entries, vec![h("head").children(c.nodes), body_node])])
  }
  pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
    let mut c = HeadCollector::default();
    for (hook, active) in &self.0 {
      if active.as_ref().is_none_or(|p| p())
        && let HeadHook::Sync(f) = hook
      {
        c.extend(f(info));
      }
    }
    HeadCollector::push_root_attrs(&mut c.nodes, c.root_attrs);
    c.nodes
  }
  /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from synchronous head hooks.
  pub fn collect_link_headers(&self, info: &PageInfo) -> Vec<String> {
    let (mut seen, mut out) = (SmallStringSet::default(), Vec::new());
    collect_link_headers_from_nodes(&self.collect(info), &mut seen, |hdr| out.push(hdr));
    out
  }
  pub async fn collect_async_with_options(&self, info: &PageInfo, opts: &RenderOptions) -> Result<Vec<Html>, SsrError> {
    if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      opts.notify_error(&SsrError::Aborted);
      return Err(SsrError::Aborted);
    }
    let active_mask: Vec<bool> = self.0.iter().map(|(_, a)| a.as_ref().is_none_or(|p| p())).collect();
    let futs: Vec<_> = self
      .0
      .iter()
      .zip(&active_mask)
      .enumerate()
      .filter_map(|(i, ((hook, _), &a))| match (hook, a) {
        (HeadHook::Async(h), true) => {
          let fut = h(info);
          Some(await_timeout(async move { Ok(fut.await) }, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64, opts.abort_signal.clone()))
        }
        _ => None,
      })
      .collect();
    let results = if futs.is_empty() { Vec::new() } else { join_all(futs).await };
    if results.iter().any(|r| matches!(r, Err(SsrError::Aborted))) || opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      opts.notify_error(&SsrError::Aborted);
      return Err(SsrError::Aborted);
    }
    let (mut resolved, mut c) = (results.into_iter(), HeadCollector::default());
    for ((hook, _), _) in self.0.iter().zip(&active_mask).filter(|(_, a)| **a) {
      match hook {
        HeadHook::Sync(f) => c.extend(f(info)),
        HeadHook::Async(_) => match resolved.next() {
          Some(Ok(nodes)) => c.extend(nodes),
          Some(Err(e)) => {
            opts.notify_error(&e);
            if opts.error_mode == ErrorMode::Strict {
              return Err(e);
            }
          }
          None => {}
        },
      }
    }
    HeadCollector::push_root_attrs(&mut c.nodes, c.root_attrs);
    Ok(c.nodes)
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
