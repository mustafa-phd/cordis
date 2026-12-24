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
  collections::{HashMap, HashSet},
  future::Future,
  prelude::v1::*,
};

pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
pub const DEFAULT_MAX_HEAD_ELEMENTS: usize = 256;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum HeadKey {
  Title,
  Charset,
  Canonical,
  MetaName(String),
  MetaProp(String),
  MetaHttpEquiv(String),
  Stylesheet(String),
  ModulePreload(String),
  Preload(Option<String>, String),
}

impl HeadKey {
  pub(crate) const fn emit_once(&self) -> bool {
    matches!(self, Self::Stylesheet(_) | Self::ModulePreload(_) | Self::Preload(_, _))
  }
}

fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else { return None };
  let attr = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  match lower_ascii(tag, &mut [0; 16])? {
    b"title" => Some(HeadKey::Title),
    b"meta" if attr("charset").is_some() => Some(HeadKey::Charset),
    b"meta" => attr("name")
      .map(|n| HeadKey::MetaName(n.to_ascii_lowercase()))
      .or_else(|| attr("property").map(|p| HeadKey::MetaProp(p.to_ascii_lowercase())))
      .or_else(|| attr("http-equiv").map(|h| HeadKey::MetaHttpEquiv(h.to_ascii_lowercase()))),
    b"link" => match lower_ascii(attr("rel")?, &mut [0; 16])? {
      b"canonical" => Some(HeadKey::Canonical),
      b"stylesheet" => Some(HeadKey::Stylesheet(attr("href")?.to_owned())),
      b"modulepreload" => Some(HeadKey::ModulePreload(attr("href")?.to_owned())),
      b"preload" => Some(HeadKey::Preload(attr("as").map(str::to_ascii_lowercase), attr("href")?.to_owned())),
      _ => None,
    },
    _ => None,
  }
}

fn html_node_to_link_header(node: &Html) -> Option<String> {
  let Html::Element(tag, attrs, _) = node else { return None };
  if !tag.eq_ignore_ascii_case("link") {
    return None;
  }
  let attr = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  format_link_header(attr("href")?, attr("rel")?, attr("as"), attr("crossorigin"))
}

pub(crate) fn collect_link_headers_from_nodes(nodes: &[Html], seen: &mut HashSet<String>, mut on_header: impl FnMut(String)) {
  let mut stack: Vec<(usize, &Html)> = nodes.iter().rev().map(|n| (0, n)).collect();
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

#[derive(Default)]
pub(crate) struct HeadCollector(pub(crate) Vec<Html>, HashMap<HeadKey, usize>);

impl HeadCollector {
  pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    self.extend_inner(items, None, 0);
  }
  pub(crate) fn extend_excluding(&mut self, items: impl IntoIterator<Item = Html>, existing: &HashSet<HeadKey>, base_count: usize) {
    self.extend_inner(items, Some(existing), base_count);
  }
  fn extend_inner(&mut self, items: impl IntoIterator<Item = Html>, existing: Option<&HashSet<HeadKey>>, base_count: usize) {
    let mut stack = Vec::new();
    for root in items {
      stack.push((0usize, root));
      while let Some((depth, mut n)) = stack.pop() {
        match &mut n {
          Html::Empty => {}
          Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(std::mem::take(v).into_iter().rev().map(|c| (depth + 1, c))),
          Html::Fragment(_) | Html::Head(_) => {}
          _ => {
            let total = base_count.saturating_add(self.0.len());
            match head_key(&n) {
              None => {
                if total < DEFAULT_MAX_HEAD_ELEMENTS {
                  self.0.push(n);
                }
              }
              Some(k) => {
                let dup = existing.is_some_and(|e| e.contains(&k)) || self.1.contains_key(&k);
                if !dup && total < DEFAULT_MAX_HEAD_ELEMENTS {
                  self.1.insert(k, self.0.len());
                  self.0.push(n);
                }
              }
            }
          }
        }
      }
    }
  }
  pub(crate) fn drain_keys(self, em: &mut HashSet<HeadKey>, keys: &mut HashSet<HeadKey>) -> Vec<Html> {
    if keys.is_empty() {
      for (k, _) in self.1 {
        if k.emit_once() {
          em.insert(k.clone());
        }
        keys.insert(k);
      }
      self.0
    } else {
      self.retain_by(|k| {
        if !keys.insert(k.clone()) {
          return false;
        }
        if k.emit_once() {
          em.insert(k);
        }
        true
      })
    }
  }
  fn retain_by(mut self, mut keep: impl FnMut(HeadKey) -> bool) -> Vec<Html> {
    let mut drop_idx: Option<Vec<bool>> = None;
    for (k, i) in self.1 {
      if !keep(k) {
        drop_idx.get_or_insert_with(|| vec![false; self.0.len()])[i] = true;
      }
    }
    if let Some(drop_idx) = drop_idx {
      let mut it = drop_idx.into_iter();
      self.0.retain(|_| !it.next().unwrap_or(false));
    }
    self.0
  }
  pub(crate) fn filter_emit_once(self, em: &mut HashSet<HeadKey>) -> Vec<Html> {
    self.retain_by(|k| !k.emit_once() || em.insert(k))
  }
  pub(crate) fn filter_resolved(node: Html, seen: &mut HashSet<HeadKey>, em: &mut HashSet<HeadKey>) -> Html {
    let mut hc = Self::default();
    hc.extend([node]);
    let mut kept = hc.retain_by(|k| {
      if !seen.insert(k.clone()) {
        return false;
      }
      if k.emit_once() {
        em.insert(k);
      }
      true
    });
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
