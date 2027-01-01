use crate::{
  error::SsrError,
  html::{Html, document, fragment, h, raw},
  http::{ascii_lower_stack, format_link_header, lookup_sorted},
  response::{AbortSignal, BootstrapScript, ErrorMode, RenderOptions, ResponseMeta, TimeoutFuture},
  sanitize::sanitize_precedence,
};
use cordis_integrity::{Blake3Hasher, InlineMap, blake3_hash, encode_hex_lower};
use futures_util::future::{BoxFuture, join_all};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, future::Future, hash::Hash, prelude::v1::*, sync::Arc};
pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
pub const DEFAULT_MAX_HEAD_ELEMENTS: usize = 256;
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
  Style(Cow<'static, str>),
  Preconnect(Box<(Option<Cow<'static, str>>, Cow<'static, str>)>),
  DnsPrefetch(Cow<'static, str>),
  Script(Cow<'static, str>),
  ModuleScript(Cow<'static, str>),
}
impl HeadKey {
  fn is_normalized(&self) -> bool {
    let is_lower = |s: &str| !s.bytes().any(|b| b.is_ascii_uppercase());
    match self {
      Self::MetaName(s) | Self::MetaProp(s) | Self::MetaHttpEquiv(s) => is_lower(s),
      Self::Preload(p) | Self::Preconnect(p) => p.0.as_deref().is_none_or(is_lower),
      Self::Style(k) | Self::Script(k) | Self::ModuleScript(k) => !k.is_empty(),
      Self::Title | Self::Charset | Self::Canonical | Self::Stylesheet(_) | Self::ModulePreload(_) | Self::DnsPrefetch(_) => true,
    }
  }
}
fn cow_lower<'a>(c: Cow<'a, str>) -> Cow<'a, str> {
  if c.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(c.to_ascii_lowercase()) } else { c }
}
type LinkAttr<'a> = Option<&'a Cow<'static, str>>;
struct LinkAttrs<'a> {
  rel: LinkAttr<'a>,
  href: LinkAttr<'a>,
  as_val: LinkAttr<'a>,
  crossorigin: LinkAttr<'a>,
  fetchpriority: LinkAttr<'a>,
  imagesrcset: LinkAttr<'a>,
  imagesizes: LinkAttr<'a>,
  media: LinkAttr<'a>,
}
fn extract_link_attrs<'a>(attrs: &'a [(Cow<'static, str>, Cow<'static, str>)]) -> LinkAttrs<'a> {
  let (mut rel, mut href, mut as_val, mut crossorigin) = (None, None, None, None);
  let (mut fetchpriority, mut imagesrcset, mut imagesizes, mut media) = (None, None, None, None);
  for (k, v) in attrs {
    match k.len() {
      2 if as_val.is_none() && k.eq_ignore_ascii_case("as") => as_val = Some(v),
      3 if rel.is_none() && k.eq_ignore_ascii_case("rel") => rel = Some(v),
      4 if href.is_none() && k.eq_ignore_ascii_case("href") => href = Some(v),
      5 if media.is_none() && k.eq_ignore_ascii_case("media") => media = Some(v),
      10 if imagesizes.is_none() && k.eq_ignore_ascii_case("imagesizes") => imagesizes = Some(v),
      11 if crossorigin.is_none() && k.eq_ignore_ascii_case("crossorigin") => crossorigin = Some(v),
      11 if imagesrcset.is_none() && k.eq_ignore_ascii_case("imagesrcset") => imagesrcset = Some(v),
      13 if fetchpriority.is_none() && k.eq_ignore_ascii_case("fetchpriority") => fetchpriority = Some(v),
      _ => {}
    }
  }
  LinkAttrs { rel, href, as_val, crossorigin, fetchpriority, imagesrcset, imagesizes, media }
}
const JS_MIME_TYPES: &[&str] = &[
  "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1",
  "text/javascript1.2", "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript",
];
fn is_js_script_type(ty: Option<&str>) -> bool {
  let Some(raw) = ty else { return true };
  raw.is_empty() || lookup_sorted(raw.trim_ascii(), JS_MIME_TYPES).is_some()
}
struct ScriptAttrs<'a> {
  src: LinkAttr<'a>,
  is_module: bool,
  preloadable: bool,
  crossorigin: LinkAttr<'a>,
}
fn extract_script_attrs<'a>(attrs: &'a [(Cow<'static, str>, Cow<'static, str>)]) -> ScriptAttrs<'a> {
  let (mut src, mut ty, mut crossorigin, mut nomodule) = (None, None, None, false);
  for (k, v) in attrs {
    match k.len() {
      3 if src.is_none() && k.eq_ignore_ascii_case("src") => src = Some(v),
      4 if ty.is_none() && k.eq_ignore_ascii_case("type") => ty = Some(v),
      8 if !nomodule && k.eq_ignore_ascii_case("nomodule") => nomodule = true,
      11 if crossorigin.is_none() && k.eq_ignore_ascii_case("crossorigin") => crossorigin = Some(v),
      _ => {}
    }
  }
  let is_module = ty.is_some_and(|t| t.trim_ascii().eq_ignore_ascii_case("module"));
  let preloadable = is_module || (!nomodule && is_js_script_type(ty.map(AsRef::as_ref)));
  ScriptAttrs { src, is_module, preloadable, crossorigin }
}
fn style_content_hash(children: &[Html]) -> Option<String> {
  if let [Html::Raw(s) | Html::Text(s)] = children {
    return Some(encode_hex_lower(&blake3_hash(s.as_bytes()).as_bytes()[..12]));
  }
  if let [Html::TypedChunk(c)] = children {
    return Some(encode_hex_lower(&blake3_hash(c.as_str().as_bytes()).as_bytes()[..12]));
  }
  let mut hasher = Blake3Hasher::new();
  let mut stack: Vec<&Html> = children.iter().rev().collect();
  while let Some(node) = stack.pop() {
    match node {
      Html::Raw(s) | Html::Text(s) => {
        hasher.update(s.as_bytes());
      }
      Html::TypedChunk(c) => {
        hasher.update(c.as_str().as_bytes());
      }
      Html::Fragment(v) => stack.extend(v.iter().rev()),
      Html::Empty => {}
      _ => return None,
    }
  }
  Some(encode_hex_lower(&hasher.finalize().as_bytes()[..12]))
}
fn extract_style_key(attrs: &[(Cow<'static, str>, Cow<'static, str>)], children: &[Html]) -> Option<(Cow<'static, str>, bool)> {
  let mut href = None;
  for (k, v) in attrs {
    if k.len() == 14 && k.eq_ignore_ascii_case("data-cordis-sk") && !v.is_empty() {
      return Some((v.clone(), true));
    }
    if href.is_none() && k.len() == 4 && k.eq_ignore_ascii_case("href") && !v.is_empty() {
      href = Some(v);
    }
  }
  if let Some(h) = href {
    return Some((h.clone(), false));
  }
  style_content_hash(children).map(|h| (Cow::Owned(h), false))
}
fn precedence_bucket(node: &Html) -> Option<Cow<'static, str>> {
  let Html::Element(tag, attrs, _) = node else { return None };
  let is_style = tag.len() == 5 && tag.eq_ignore_ascii_case("style");
  let is_link = !is_style && tag.len() == 4 && tag.eq_ignore_ascii_case("link");
  if !is_style && !is_link {
    return None;
  }
  let (mut is_sheet, mut prec): (bool, Option<(&Cow<'static, str>, &str)>) = (is_style, None);
  for (k, v) in attrs {
    if is_link && !is_sheet && k.len() == 3 && k.eq_ignore_ascii_case("rel") {
      is_sheet = v.eq_ignore_ascii_case("stylesheet");
    } else if k.len() == 13 && k.eq_ignore_ascii_case("data-cordis-p") {
      if let Some(clean) = sanitize_precedence(v) {
        prec = Some((v, clean));
      }
    } else if prec.is_none()
      && k.len() == 10
      && k.eq_ignore_ascii_case("precedence")
      && let Some(clean) = sanitize_precedence(v)
    {
      prec = Some((v, clean));
    }
  }
  if !is_sheet {
    return None;
  }
  let (raw, clean) = prec?;
  Some(if clean.len() == raw.len() { cow_lower(raw.clone()) } else { Cow::Owned(clean.to_ascii_lowercase()) })
}
fn precedence_rank(bucket: &str) -> u8 {
  match bucket {
    "reset" => 0,
    "base" => 1,
    "low" => 2,
    "default" => 3,
    "medium" => 4,
    "components" => 5,
    "utilities" => 6,
    "overrides" => 8,
    "high" => 9,
    _ => 7,
  }
}
fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, children) = node else { return None };
  match tag.len() {
    5 if tag.eq_ignore_ascii_case("title") => Some(HeadKey::Title),
    5 if tag.eq_ignore_ascii_case("style") => extract_style_key(attrs, children).map(|(k, _)| HeadKey::Style(k)),
    4 if tag.eq_ignore_ascii_case("meta") => {
      let (mut name, mut prop, mut he) = (None, None, None);
      for (k, v) in attrs {
        match k.len() {
          7 if k.eq_ignore_ascii_case("charset") => return Some(HeadKey::Charset),
          4 if name.is_none() && k.eq_ignore_ascii_case("name") => name = Some(v),
          8 if prop.is_none() && k.eq_ignore_ascii_case("property") => prop = Some(v),
          10 if he.is_none() && k.eq_ignore_ascii_case("http-equiv") => he = Some(v),
          _ => {}
        }
      }
      name.map(|n| HeadKey::MetaName(cow_lower(n.clone()))).or_else(|| prop.map(|p| HeadKey::MetaProp(cow_lower(p.clone())))).or_else(|| he.map(|h| HeadKey::MetaHttpEquiv(cow_lower(h.clone()))))
    }
    4 if tag.eq_ignore_ascii_case("link") => {
      let LinkAttrs { rel, href, as_val, crossorigin: co, .. } = extract_link_attrs(attrs);
      let rel = rel?;
      match rel.len() {
        7 if rel.eq_ignore_ascii_case("preload") => Some(HeadKey::Preload(Box::new((as_val.map(|a| cow_lower(a.clone())), href?.clone())))),
        9 if rel.eq_ignore_ascii_case("canonical") => Some(HeadKey::Canonical),
        10 if rel.eq_ignore_ascii_case("stylesheet") => Some(HeadKey::Stylesheet(href?.clone())),
        10 if rel.eq_ignore_ascii_case("preconnect") => Some(HeadKey::Preconnect(Box::new((co.map(|c| cow_lower(c.clone())), href?.clone())))),
        12 if rel.eq_ignore_ascii_case("dns-prefetch") => Some(HeadKey::DnsPrefetch(href?.clone())),
        13 if rel.eq_ignore_ascii_case("modulepreload") => Some(HeadKey::ModulePreload(href?.clone())),
        _ => None,
      }
    }
    6 if tag.eq_ignore_ascii_case("script") => {
      let ScriptAttrs { src, is_module, .. } = extract_script_attrs(attrs);
      let src = src.filter(|s| !s.is_empty())?;
      Some(if is_module { HeadKey::ModuleScript(src.clone()) } else { HeadKey::Script(src.clone()) })
    }
    _ => None,
  }
}
type InlineSet<K> = Option<Box<InlineMap<K, ()>>>;
#[inline]
fn set_insert<K: Eq + Hash>(s: &mut InlineSet<K>, k: K) -> bool {
  s.get_or_insert_with(Default::default).insert_if_absent(k, ())
}
#[derive(Default)]
pub(crate) struct HeadKeySet(InlineSet<HeadKey>);
impl From<&HeadKeySet> for Vec<HeadKey> {
  fn from(set: &HeadKeySet) -> Self {
    let mut out = Vec::new();
    if let Some(map) = set.0.as_deref() {
      map.keys().for_each(|k| out.push(k.clone()));
    }
    out
  }
}
impl HeadKeySet {
  pub(crate) fn from_slice(keys: &[HeadKey]) -> Self {
    let mut set = Self::default();
    for k in keys {
      set_insert(&mut set.0, k.clone());
    }
    set
  }
}
impl TryFrom<&[HeadKey]> for HeadKeySet {
  type Error = ();
  fn try_from(keys: &[HeadKey]) -> Result<Self, ()> {
    if keys.len() > DEFAULT_MAX_HEAD_ELEMENTS {
      return Err(());
    }
    let mut set = Self::default();
    for k in keys {
      if !k.is_normalized() || !set_insert(&mut set.0, k.clone()) {
        return Err(());
      }
    }
    Ok(set)
  }
}
#[derive(Default)]
pub(crate) struct LinkHeaderSet(InlineSet<String>);
impl LinkHeaderSet {
  pub(crate) fn collect(&mut self, nodes: Option<&[Html]>, scripts: &[BootstrapScript], modules: &[BootstrapScript], extra_raw: &[String], mut on_header: impl FnMut(String)) {
    for hdr in extra_raw {
      if set_insert(&mut self.0, hdr.clone()) {
        on_header(hdr.clone());
      }
    }
    let mut push = |hdr: String| {
      if set_insert(&mut self.0, hdr.clone()) {
        on_header(hdr);
      }
    };
    if let Some(nodes) = nodes {
      let mut stack: Vec<_> = nodes.iter().rev().map(|n| (0usize, n)).collect();
      while let Some((depth, node)) = stack.pop() {
        match node {
          Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(v.iter().rev().map(|c| (depth + 1, c))),
          Html::Element(tag, attrs, _) if tag.eq_ignore_ascii_case("link") => {
            let LinkAttrs { rel, href, as_val, crossorigin: co, fetchpriority, imagesrcset, imagesizes, media } = extract_link_attrs(attrs);
            if let (Some(href), Some(rel)) = (href, rel)
              && let Some(hdr) = crate::http::format_link_header_with_options(
                href.as_ref(),
                rel.as_ref(),
                as_val.map(AsRef::as_ref),
                co.map(AsRef::as_ref),
                crate::http::LinkHeaderOptions {
                  fetchpriority: fetchpriority.map(AsRef::as_ref),
                  imagesrcset: imagesrcset.map(AsRef::as_ref),
                  imagesizes: imagesizes.map(AsRef::as_ref),
                  media: media.map(AsRef::as_ref),
                },
              )
            {
              push(hdr);
            }
          }
          Html::Element(tag, attrs, _) if tag.len() == 6 && tag.eq_ignore_ascii_case("script") => {
            let ScriptAttrs { src, is_module, preloadable, crossorigin: co } = extract_script_attrs(attrs);
            if preloadable
              && let Some(src) = src.filter(|s| !s.is_empty())
              && let Some(hdr) = format_link_header(src.as_ref(), if is_module { "modulepreload" } else { "preload" }, (!is_module).then_some("script"), co.map(AsRef::as_ref))
            {
              push(hdr);
            }
          }
          _ => {}
        }
      }
    }
    for (list, rel, as_val) in [(scripts, "preload", Some("script")), (modules, "modulepreload", None)] {
      list.iter().filter_map(|entry| format_link_header(&entry.src, rel, as_val, entry.crossorigin.as_deref())).for_each(&mut push);
    }
  }
}
#[derive(Default)]
pub(crate) struct AttrCollectorMap<'a> {
  pub entries: Vec<(Cow<'a, str>, Cow<'a, str>)>,
  index: Option<Box<InlineMap<Cow<'a, str>, usize>>>,
}
impl<'a> AttrCollectorMap<'a> {
  #[inline]
  pub(crate) fn find_index(&self, name: &str) -> Option<usize> {
    let map = self.index.as_deref()?;
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
      return map.get(name).copied();
    }
    let mut buf = [0u8; 64];
    if let Some(low) = ascii_lower_stack(name, &mut buf) {
      return map.get(low).copied();
    }
    map.get(name.to_ascii_lowercase().as_str()).copied()
  }
  fn push_capped(&mut self, key: Cow<'a, str>, val: Cow<'a, str>, max_len: usize) {
    let key = cow_lower(key);
    if let Some(&idx) = self.index.as_deref().and_then(|m| m.get(&key)) {
      if key.as_ref() != "class" {
        self.entries[idx].1 = val;
      } else if !val.is_empty() {
        let cur = &mut self.entries[idx].1;
        if cur.is_empty() { *cur = val } else { cur.to_mut().extend([" ", &*val]) }
      }
    } else if self.entries.len() < max_len {
      let idx = self.entries.len();
      self.index.get_or_insert_with(Default::default).insert_if_absent(key.clone(), idx);
      self.entries.push((key, val));
    }
  }
}
impl<'a> Extend<(Cow<'a, str>, Cow<'a, str>)> for AttrCollectorMap<'a> {
  fn extend<T: IntoIterator<Item = (Cow<'a, str>, Cow<'a, str>)>>(&mut self, iter: T) {
    for (k, v) in iter {
      self.push_capped(k, v, DEFAULT_MAX_HEAD_ELEMENTS);
    }
  }
}
#[derive(Default)]
pub(crate) struct HeadCollector {
  nodes: Vec<Html>,
  keys: Option<Box<InlineMap<HeadKey, usize>>>,
  root_attrs: [AttrCollectorMap<'static>; 2],
  has_precedence: bool,
}
impl AsRef<[Html]> for HeadCollector {
  fn as_ref(&self) -> &[Html] {
    &self.nodes
  }
}
impl Extend<Html> for HeadCollector {
  fn extend<I: IntoIterator<Item = Html>>(&mut self, items: I) {
    let mut stack = Vec::new();
    for root in items {
      self.push_or_descend(root, 0, &mut stack);
      while let Some((depth, n)) = stack.pop() {
        self.push_or_descend(n, depth, &mut stack);
      }
    }
  }
}
impl HeadCollector {
  fn push_or_descend(&mut self, mut n: Html, depth: usize, stack: &mut Vec<(usize, Html)>) {
    match &mut n {
      Html::HtmlAttrs(a) => self.root_attrs[0].extend(std::mem::take(a)),
      Html::BodyAttrs(a) => self.root_attrs[1].extend(std::mem::take(a)),
      Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(std::mem::take(v).into_iter().rev().map(|c| (depth + 1, c))),
      Html::Empty | Html::Fragment(_) | Html::Head(_) => {}
      other if self.nodes.len() < DEFAULT_MAX_HEAD_ELEMENTS => {
        let key = head_key(other);
        let style_key = match &key {
          Some(HeadKey::Style(k)) => Some(k.clone()),
          _ => None,
        };
        if key.is_none_or(|k| self.keys.get_or_insert_with(Default::default).insert_if_absent(k, self.nodes.len())) {
          if let Some(sk) = style_key
            && let Html::Element(_, attrs, _) = &mut n
          {
            if let Some((_, val)) = attrs.iter_mut().find(|(k, _)| k.len() == 14 && k.eq_ignore_ascii_case("data-cordis-sk")) {
              if val.is_empty() {
                *val = sk;
              }
            } else {
              attrs.push((Cow::Borrowed("data-cordis-sk"), sk));
            }
          }
          if !self.has_precedence && precedence_bucket(&n).is_some() {
            self.has_precedence = true;
          }
          self.nodes.push(n);
        }
      }
      _ => {}
    }
  }
  pub(crate) fn finish(&mut self, seen: Option<&mut HeadKeySet>) -> (Vec<Html>, [AttrCollectorMap<'static>; 2]) {
    let mut nodes = std::mem::take(&mut self.nodes);
    let has_prec = std::mem::take(&mut self.has_precedence);
    if let Some(seen) = seen
      && let Some(map) = self.keys.take()
    {
      let mut drop_idx: Option<Vec<bool>> = None;
      map.for_each(|k, i| {
        if !set_insert(&mut seen.0, k) && i < nodes.len() {
          drop_idx.get_or_insert_with(|| vec![false; nodes.len()])[i] = true;
        }
      });
      if let Some(drop_idx) = drop_idx {
        let mut it = drop_idx.into_iter();
        nodes.retain(|_| !it.next().unwrap_or(false));
      }
    }
    if has_prec && nodes.len() > 1 {
      let mut plain = Vec::with_capacity(nodes.len());
      let mut buckets: InlineMap<Cow<'static, str>, Vec<Html>> = InlineMap::new();
      for node in nodes {
        if let Some(b) = precedence_bucket(&node) {
          if let Some(list) = buckets.get_mut(&b) {
            list.push(node);
          } else {
            buckets.insert(b, vec![node]);
          }
        } else {
          plain.push(node);
        }
      }
      if !buckets.is_empty() {
        let mut ordered: Vec<(Cow<'static, str>, Vec<Html>)> = buckets.into_iter().collect();
        ordered.sort_by(|(a, _), (b, _)| precedence_rank(a).cmp(&precedence_rank(b)).then_with(|| a.cmp(b)));
        for (_, group) in ordered {
          plain.extend(group);
        }
      }
      nodes = plain;
    }
    (nodes, std::mem::take(&mut self.root_attrs))
  }
  fn push_root_attrs(dst: &mut Vec<Html>, [ha, ba]: [AttrCollectorMap<'static>; 2]) {
    dst.extend((!ha.entries.is_empty()).then_some(Html::HtmlAttrs(ha.entries)));
    dst.extend((!ba.entries.is_empty()).then_some(Html::BodyAttrs(ba.entries)));
  }
  pub(crate) fn filter_resolved(node: Html, seen: &mut HeadKeySet) -> Html {
    let mut hc = Self::default();
    hc.extend([node]);
    let (mut kept, attrs) = hc.finish(Some(seen));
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
type AsyncHeadFn = Box<dyn Fn(&PageInfo) -> BoxFuture<'static, Result<Vec<Html>, SsrError>> + Send + Sync>;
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
  pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect(info), body)
  }
  /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from synchronous head hooks.
  pub fn collect_link_headers(&self, info: &PageInfo) -> Vec<String> {
    let (mut s, mut o) = (LinkHeaderSet::default(), Vec::new());
    s.collect(Some(&self.collect(info)), &[], &[], &[], |h| o.push(h));
    o
  }
  pub async fn collect_async(&self, info: &PageInfo) -> Vec<Html> {
    self.collect_async_with_options(info, &RenderOptions::default()).await.unwrap_or_default()
  }
  pub async fn document_async_with_options(&self, lang: &'static str, info: &PageInfo, body: Html, opts: &RenderOptions) -> Result<Html, SsrError> {
    Ok(Self::wrap(lang, info, self.collect_async_with_options(info, opts).await?, body))
  }
  pub async fn document_async(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect_async(info).await, body)
  }
  pub fn register_fn(&mut self, f: impl Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static) -> &mut Self {
    self.0.push((HeadHook::Sync(Box::new(f)), None));
    self
  }
  pub fn register_async_fn<Fut: Future<Output = Vec<Html>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.register_fallible_async_fn(move |info| {
      let fut = f(info);
      async move { Ok(fut.await) }
    })
  }
  pub fn register_async_fn_when<P: Fn() -> bool + Send + Sync + 'static, Fut: Future<Output = Vec<Html>> + Send + 'static>(
    &mut self, active: P, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static,
  ) -> &mut Self {
    self.register_fallible_async_fn_when(active, move |info| {
      let fut = f(info);
      async move { Ok(fut.await) }
    })
  }
  pub fn register_fallible_async_fn<Fut: Future<Output = Result<Vec<Html>, SsrError>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.0.push((HeadHook::Async(Box::new(move |info| Box::pin(f(info)))), None));
    self
  }
  pub fn register_fallible_async_fn_when<P: Fn() -> bool + Send + Sync + 'static, Fut: Future<Output = Result<Vec<Html>, SsrError>> + Send + 'static>(
    &mut self, active: P, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static,
  ) -> &mut Self {
    self.0.push((HeadHook::Async(Box::new(move |info| Box::pin(f(info)))), Some(Arc::new(active))));
    self
  }
  fn wrap(lang: &'static str, info: &PageInfo, extra: Vec<Html>, mut body: Html) -> Html {
    let mut c = HeadCollector::default();
    c.extend([h("meta").attr("charset", "utf-8"), h("meta").attr("name", "viewport").attr("content", "width=device-width, initial-scale=1"), h("title").text(info.title.clone())]);
    c.extend(extra);
    let (nodes, [ha, ba]) = c.finish(None);
    if ha.entries.is_empty() && ba.entries.is_empty() {
      return document(lang, h("head").children(nodes), body);
    }
    let mut html_merged = AttrCollectorMap::default();
    html_merged.extend([(Cow::Borrowed("lang"), Cow::Borrowed(lang))].into_iter().chain(ha.entries));
    if !ba.entries.is_empty() {
      if let Html::Element(tag, ref mut attrs, _) = body
        && tag.eq_ignore_ascii_case("body")
      {
        let mut m = AttrCollectorMap::default();
        m.extend(std::mem::take(attrs).into_iter().chain(ba.entries));
        *attrs = m.entries;
      } else {
        body = Html::Fragment(vec![Html::BodyAttrs(ba.entries), body]);
      }
    }
    fragment([raw("<!doctype html>"), Html::Element("html", html_merged.entries, vec![h("head").children(nodes), body])])
  }
  pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
    let mut c = HeadCollector::default();
    for (hook, active) in &self.0 {
      if let HeadHook::Sync(f) = hook
        && active.as_ref().is_none_or(|p| p())
      {
        c.extend(f(info));
      }
    }
    let (mut nodes, root_attrs) = c.finish(None);
    HeadCollector::push_root_attrs(&mut nodes, root_attrs);
    nodes
  }
  pub async fn collect_async_with_options(&self, info: &PageInfo, opts: &RenderOptions) -> Result<Vec<Html>, SsrError> {
    let is_aborted = || opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted);
    let fail_abort = || {
      opts.notify_error(&SsrError::Aborted);
      Err(SsrError::Aborted)
    };
    if is_aborted() {
      return fail_abort();
    }
    let active: Vec<&HeadHook> = self.0.iter().filter(|(_, a)| a.as_ref().is_none_or(|p| p())).map(|(h, _)| h).collect();
    let futs: Vec<_> = active
      .iter()
      .enumerate()
      .filter_map(|(i, hook)| match hook {
        HeadHook::Async(h) => {
          let fut = h(info);
          #[cfg(not(target_arch = "wasm32"))]
          let has_rt = tokio::runtime::Handle::try_current().is_ok();
          #[cfg(target_arch = "wasm32")]
          let has_rt = false;
          Some(TimeoutFuture::new_checked(fut, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64, has_rt, opts.abort_signal.clone()))
        }
        HeadHook::Sync(_) => None,
      })
      .collect();
    let results = if futs.is_empty() { Vec::new() } else { join_all(futs).await };
    if results.iter().any(|r| matches!(r, Err(SsrError::Aborted))) || is_aborted() {
      return fail_abort();
    }
    let (mut resolved, mut c) = (results.into_iter(), HeadCollector::default());
    for hook in active {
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
    let (mut nodes, root_attrs) = c.finish(None);
    HeadCollector::push_root_attrs(&mut nodes, root_attrs);
    Ok(nodes)
  }
}
