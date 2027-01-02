use crate::{error::SsrError, escape::escape_style, scan::CleanHtmlValidator};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, future::Future, prelude::v1::*};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientDirective {
  Load,
  Idle(Option<u32>),
  Visible(Option<Cow<'static, str>>),
  Media(Cow<'static, str>),
  Only(Option<Cow<'static, str>>),
  Interaction(Option<Cow<'static, str>>),
}
impl ClientDirective {
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Load => "load",
      Self::Idle(_) => "idle",
      Self::Visible(_) => "visible",
      Self::Media(_) => "media",
      Self::Only(_) => "only",
      Self::Interaction(_) => "interaction",
    }
  }
}
pub(crate) type Attrs = Vec<(Cow<'static, str>, Cow<'static, str>)>;
pub struct Island {
  pub name: Cow<'static, str>,
  pub props: Vec<u8>,
  pub directive: Option<ClientDirective>,
  pub module_url: Option<Cow<'static, str>>,
  pub child: Html,
  pub fallback: Option<Html>,
}
/// Deferred server-rendered island emitted as `<cordis-island data-cordis-server="1">`.
pub struct ServerIsland {
  pub name: Cow<'static, str>,
  pub props: Vec<u8>,
  pub directive: Option<ClientDirective>,
  pub endpoint: Option<Cow<'static, str>>,
  pub fallback: Html,
  pub slots: Vec<(Cow<'static, str>, Html)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredPayload {
  Json(String),
  Bytes(Vec<u8>),
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TemplateChunkFlags(u8);
impl TemplateChunkFlags {
  pub const EMPTY: Self = Self(0);
  const CLEAN: Self = Self(1);
  #[inline(always)]
  pub(crate) const fn from_clean(clean: bool) -> Self {
    if clean { Self::CLEAN } else { Self::EMPTY }
  }
  #[inline(always)]
  pub const fn intersect(self, other: Self) -> Self {
    Self(self.0 & other.0)
  }
  #[inline(always)]
  pub const fn is_clean(self) -> bool {
    (self.0 & Self::CLEAN.0) == Self::CLEAN.0
  }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedHtmlChunk(Cow<'static, str>, TemplateChunkFlags);
impl From<VerifiedHtmlChunk> for (Cow<'static, str>, TemplateChunkFlags) {
  #[inline(always)]
  fn from(c: VerifiedHtmlChunk) -> Self {
    (c.0, c.1)
  }
}
impl VerifiedHtmlChunk {
  #[inline(always)]
  pub fn as_str(&self) -> &str {
    &self.0
  }
  #[inline(always)]
  pub const fn flags(&self) -> TemplateChunkFlags {
    self.1
  }
}
/// Reveal order for coordinated [`suspense_list`] streaming boundaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RevealOrder {
  #[default]
  Forwards,
  Backwards,
  Together,
}

/// Tail visibility policy for unrevealed items in a [`suspense_list`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SuspenseListTail {
  #[default]
  Collapsed,
  Hidden,
}

pub enum Html {
  Element(&'static str, Attrs, Vec<Html>),
  Text(Cow<'static, str>),
  Raw(Cow<'static, str>),
  TypedChunk(VerifiedHtmlChunk),
  Fragment(Vec<Html>),
  Head(Vec<Html>),
  Suspense(Box<Html>, Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  SuspenseList(RevealOrder, Option<SuspenseListTail>, Vec<Html>),
  ErrorBoundary(Box<Html>, Box<Html>),
  Blocking(Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Postponed(Cow<'static, str>, Box<Html>, Option<Box<Html>>),
  DeferredData(Cow<'static, str>, BoxFuture<'static, Result<DeferredPayload, SsrError>>),
  Island(Box<Island>),
  ServerIsland(Box<ServerIsland>),
  HtmlAttrs(Attrs),
  BodyAttrs(Attrs),
  Empty,
}
impl Html {
  #[cold]
  #[inline(never)]
  fn drop_iterative(&mut self) {
    let mut stack = vec![std::mem::replace(self, Html::Empty)];
    while let Some(mut node) = stack.pop() {
      match &mut node {
        Html::Element(_, _, v) | Html::Fragment(v) | Html::Head(v) | Html::SuspenseList(_, _, v) => stack.extend(std::mem::take(v)),
        Html::Island(i) => stack.extend([std::mem::replace(&mut i.child, Html::Empty)].into_iter().chain(i.fallback.take())),
        Html::ServerIsland(i) => {
          stack.push(std::mem::replace(&mut i.fallback, Html::Empty));
          stack.extend(std::mem::take(&mut i.slots).into_iter().map(|(_, h)| h));
        }
        Html::Suspense(fb, efb, _) | Html::Postponed(_, fb, efb) => stack.extend([std::mem::replace(fb.as_mut(), Html::Empty)].into_iter().chain(efb.take().map(|b| *b))),
        Html::ErrorBoundary(fb, ch) => {
          stack.push(std::mem::replace(fb.as_mut(), Html::Empty));
          stack.push(std::mem::replace(ch.as_mut(), Html::Empty));
        }
        Html::Blocking(efb, _) => stack.extend(efb.take().map(|b| *b)),
        _ => {}
      }
    }
  }
}
impl Drop for Html {
  #[inline]
  fn drop(&mut self) {
    match self {
      Html::Element(_, _, v) | Html::Fragment(v) | Html::Head(v) | Html::SuspenseList(_, _, v) if !v.is_empty() => self.drop_iterative(),
      Html::Island(i) if !matches!(i.child, Html::Empty) || i.fallback.is_some() => self.drop_iterative(),
      Html::ServerIsland(i) if !matches!(i.fallback, Html::Empty) || !i.slots.is_empty() => self.drop_iterative(),
      Html::Suspense(fb, efb, _) | Html::Postponed(_, fb, efb) if !matches!(**fb, Html::Empty) || efb.is_some() => self.drop_iterative(),
      Html::ErrorBoundary(fb, ch) if !matches!(**fb, Html::Empty) || !matches!(**ch, Html::Empty) => self.drop_iterative(),
      Html::Blocking(Some(_), _) => self.drop_iterative(),
      _ => {}
    }
  }
}
macro_rules! impl_from_html {
  ($( $ty:ty => |$v:ident| $body:expr ),* $(,)?) => {
    $(
      impl From<$ty> for Html {
        fn from($v: $ty) -> Self {
          $body
        }
      }
    )*
  };
}
impl_from_html!(
  &'static str => |s| Html::Text(Cow::Borrowed(s)),
  String => |s| Html::Text(Cow::Owned(s)),
  Cow<'static, str> => |s| Html::Text(s),
  Option<Html> => |o| o.unwrap_or(Html::Empty),
);
impl<T: Into<Html>> From<Vec<T>> for Html {
  fn from(v: Vec<T>) -> Self {
    fragment(v)
  }
}
#[inline]
pub fn h(tag: &'static str) -> Html {
  Html::Element(tag, Vec::new(), Vec::new())
}
#[inline]
pub fn raw(s: impl Into<Cow<'static, str>>) -> Html {
  Html::Raw(s.into())
}
#[inline]
pub fn verified_chunk(s: impl Into<Cow<'static, str>>) -> Html {
  let s = s.into();
  let mut v = CleanHtmlValidator::default();
  v.feed_chunk(&s);
  Html::TypedChunk(VerifiedHtmlChunk(s, v.finish()))
}
pub fn fragment(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::Fragment(items.into_iter().map(Into::into).collect())
}
pub fn head(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::Head(items.into_iter().map(Into::into).collect())
}
pub fn island(name: impl Into<Cow<'static, str>>, props: Vec<u8>, directive: Option<ClientDirective>, child: impl Into<Html>) -> Html {
  Html::Island(Box::new(Island { name: name.into(), props, directive, module_url: None, child: child.into(), fallback: None }))
}
/// Creates a deferred Server Island with pre-encoded `postcard` props and fallback HTML.
pub fn server_island(name: impl Into<Cow<'static, str>>, props: Vec<u8>, fallback: impl Into<Html>) -> Html {
  Html::ServerIsland(Box::new(ServerIsland { name: name.into(), props, directive: None, endpoint: None, fallback: fallback.into(), slots: Vec::new() }))
}
/// Creates a deferred Server Island by `postcard`-encoding `props`.
pub fn try_server_island<T: Serialize>(name: impl Into<Cow<'static, str>>, props: &T, fallback: impl Into<Html>) -> Result<Html, SsrError> {
  let bytes = postcard::to_allocvec(props).map_err(|e| SsrError::Codec(e.to_string()))?;
  Ok(server_island(name, bytes, fallback))
}
#[inline]
pub fn document(lang: &'static str, head: Html, body: Html) -> Html {
  Html::Fragment(vec![raw("<!doctype html>"), Html::Element("html", vec![(Cow::Borrowed("lang"), Cow::Borrowed(lang))], vec![head, body])])
}
#[inline]
pub fn title(text: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("title", Vec::new(), vec![Html::Text(text.into())])
}
#[inline]
pub fn charset(enc: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("meta", vec![(Cow::Borrowed("charset"), enc.into())], Vec::new())
}
#[inline]
pub fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("meta", vec![(Cow::Borrowed("name"), name.into()), (Cow::Borrowed("content"), content.into())], Vec::new())
}
pub fn html_attrs() -> Html {
  Html::HtmlAttrs(Vec::new())
}
pub fn body_attrs() -> Html {
  Html::BodyAttrs(Vec::new())
}
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
  let css = css.into();
  h("style").child(Html::Raw(if let Cow::Owned(s) = escape_style(&css) { Cow::Owned(s) } else { css }))
}
/// Optional attributes for resource hint helpers (`preload*_with_options`, `preinit*_with_options`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceHintOptions {
  pub crossorigin: Option<Cow<'static, str>>,
  pub fetchpriority: Option<Cow<'static, str>>,
  pub integrity: Option<Cow<'static, str>>,
  pub imagesrcset: Option<Cow<'static, str>>,
  pub imagesizes: Option<Cow<'static, str>>,
  pub media: Option<Cow<'static, str>>,
  pub nonce: Option<Cow<'static, str>>,
}
macro_rules! hint_opt_builders {
  ($( $m:ident : $f:ident ),* $(,)?) => {
    impl ResourceHintOptions {
      $(
        pub fn $m(mut self, v: impl Into<Cow<'static, str>>) -> Self {
          self.$f = Some(v.into());
          self
        }
      )*
    }
  };
}
hint_opt_builders!(
  with_crossorigin: crossorigin,
  with_fetchpriority: fetchpriority,
  with_integrity: integrity,
  with_imagesrcset: imagesrcset,
  with_imagesizes: imagesizes,
  with_media: media,
  with_nonce: nonce,
);
impl ResourceHintOptions {
  #[inline]
  fn from_crossorigin(crossorigin: Option<&'static str>) -> Self {
    Self { crossorigin: crossorigin.map(Cow::Borrowed), ..Self::default() }
  }
}
#[inline]
fn push_hint_opts(attrs: &mut Attrs, opts: ResourceHintOptions, allow_image: bool, allow_media: bool) {
  let pairs = [
    ("crossorigin", opts.crossorigin),
    ("fetchpriority", opts.fetchpriority),
    ("integrity", opts.integrity),
    ("imagesrcset", if allow_image { opts.imagesrcset } else { None }),
    ("imagesizes", if allow_image { opts.imagesizes } else { None }),
    ("media", if allow_media { opts.media } else { None }),
    ("nonce", opts.nonce),
  ];
  for (k, v) in pairs {
    if let Some(val) = v {
      attrs.push((Cow::Borrowed(k), val));
    }
  }
}
#[inline]
fn head_link(rel: &'static str, href: Cow<'static, str>, extra: Option<(&'static str, Cow<'static, str>)>, opts: Option<(ResourceHintOptions, bool)>) -> Html {
  let mut attrs = Vec::with_capacity(2 + usize::from(extra.is_some()) + usize::from(opts.is_some()) * 4);
  attrs.push((Cow::Borrowed("rel"), Cow::Borrowed(rel)));
  attrs.push((Cow::Borrowed("href"), href));
  if let Some((k, v)) = extra {
    attrs.push((Cow::Borrowed(k), v));
  }
  if let Some((o, allow_image)) = opts {
    push_hint_opts(&mut attrs, o, allow_image, true);
  }
  Html::Head(vec![Html::Element("link", attrs, Vec::new())])
}
/// Emits a hoisted `<link rel="dns-prefetch" href="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn prefetch_dns(href: impl Into<Cow<'static, str>>) -> Html {
  head_link("dns-prefetch", href.into(), None, None)
}
/// Emits a hoisted `<link rel="preconnect" href="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn preconnect(href: impl Into<Cow<'static, str>>, crossorigin: Option<&'static str>) -> Html {
  head_link("preconnect", href.into(), None, crossorigin.map(|co| (ResourceHintOptions::from_crossorigin(Some(co)), false)))
}
/// Emits a hoisted `<link rel="preload" href="..." as="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn preload(href: impl Into<Cow<'static, str>>, as_type: impl Into<Cow<'static, str>>, crossorigin: Option<&'static str>) -> Html {
  head_link("preload", href.into(), Some(("as", as_type.into())), crossorigin.map(|co| (ResourceHintOptions::from_crossorigin(Some(co)), false)))
}
/// Emits a hoisted `<link rel="preload" href="..." as="...">` resource hint with [`ResourceHintOptions`] wrapped in [`Html::Head`].
#[inline]
pub fn preload_with_options(href: impl Into<Cow<'static, str>>, as_type: impl Into<Cow<'static, str>>, opts: ResourceHintOptions) -> Html {
  let as_val = as_type.into();
  let allow_image = as_val.trim().eq_ignore_ascii_case("image");
  head_link("preload", href.into(), Some(("as", as_val)), Some((opts, allow_image)))
}
/// Emits a hoisted `<link rel="modulepreload" href="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn preload_module(href: impl Into<Cow<'static, str>>) -> Html {
  head_link("modulepreload", href.into(), None, None)
}
/// Emits a hoisted `<link rel="modulepreload" href="...">` resource hint with [`ResourceHintOptions`] wrapped in [`Html::Head`].
#[inline]
pub fn preload_module_with_options(href: impl Into<Cow<'static, str>>, opts: ResourceHintOptions) -> Html {
  head_link("modulepreload", href.into(), None, Some((opts, false)))
}
/// Emits a hoisted `<link rel="stylesheet" href="...">` with optional precedence wrapped in [`Html::Head`].
#[inline]
pub fn preinit_style(href: impl Into<Cow<'static, str>>, precedence: Option<&'static str>) -> Html {
  head_link("stylesheet", href.into(), precedence.map(|p| ("precedence", Cow::Borrowed(p))), None)
}
/// Emits a hoisted `<link rel="stylesheet" href="...">` with optional precedence and [`ResourceHintOptions`] wrapped in [`Html::Head`].
#[inline]
pub fn preinit_style_with_options(href: impl Into<Cow<'static, str>>, precedence: Option<&'static str>, opts: ResourceHintOptions) -> Html {
  head_link("stylesheet", href.into(), precedence.map(|p| ("precedence", Cow::Borrowed(p))), Some((opts, false)))
}
#[inline]
fn head_script(src: Cow<'static, str>, is_module: bool, opts: ResourceHintOptions) -> Html {
  let mut attrs = Vec::with_capacity(6);
  attrs.push(if is_module { (Cow::Borrowed("type"), Cow::Borrowed("module")) } else { (Cow::Borrowed("async"), Cow::Borrowed("")) });
  attrs.push((Cow::Borrowed("src"), src));
  push_hint_opts(&mut attrs, opts, false, false);
  Html::Head(vec![Html::Element("script", attrs, Vec::new())])
}
/// Emits a hoisted `<script async src="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn preinit_script(src: impl Into<Cow<'static, str>>, crossorigin: Option<&'static str>) -> Html {
  head_script(src.into(), false, ResourceHintOptions::from_crossorigin(crossorigin))
}
/// Emits a hoisted `<script async src="...">` resource hint with [`ResourceHintOptions`] wrapped in [`Html::Head`].
#[inline]
pub fn preinit_script_with_options(src: impl Into<Cow<'static, str>>, opts: ResourceHintOptions) -> Html {
  head_script(src.into(), false, opts)
}
/// Emits a hoisted `<script type="module" src="...">` resource hint wrapped in [`Html::Head`].
#[inline]
pub fn preinit_module(src: impl Into<Cow<'static, str>>, crossorigin: Option<&'static str>) -> Html {
  head_script(src.into(), true, ResourceHintOptions::from_crossorigin(crossorigin))
}
/// Emits a hoisted `<script type="module" src="...">` resource hint with [`ResourceHintOptions`] wrapped in [`Html::Head`].
#[inline]
pub fn preinit_module_with_options(src: impl Into<Cow<'static, str>>, opts: ResourceHintOptions) -> Html {
  head_script(src.into(), true, opts)
}
macro_rules! boundary_helpers {
  ($plain:ident, $try_fn:ident, $with_fb:ident, $( $pre:ident : $pre_ty:ty, )? |$efb:ident, $fut:ident| $build:expr) => {
    pub fn $plain($($pre: $pre_ty,)? c: impl Future<Output = Html> + Send + 'static) -> Html {
      $try_fn($($pre,)? async move { Ok::<Html, SsrError>(c.await) })
    }
    pub fn $try_fn<E: Into<SsrError>>($($pre: $pre_ty,)? c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
      $with_fb($($pre,)? None, c)
    }
    pub fn $with_fb<E: Into<SsrError>>($($pre: $pre_ty,)? $efb: Option<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
      let $fut = Box::pin(async move { c.await.map_err(Into::into) });
      $build
    }
  };
}
boundary_helpers!(suspense, try_suspense, try_suspense_with_fallback, loading: impl Into<Html>, |efb, fut| Html::Suspense(Box::new(loading.into()), efb.map(Box::new), fut));
/// Coordinates streaming reveal order and tail fallback visibility across a list of child nodes
/// containing [`suspense`] boundaries without blocking unrelated page sections.
pub fn suspense_list(reveal_order: RevealOrder, tail: Option<SuspenseListTail>, items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::SuspenseList(reveal_order, tail, items.into_iter().map(Into::into).collect())
}
/// Isolates async rendering failures within `child` behind a single scoped `fallback` UI.
///
/// If any descendant boundary inside `child` fails (and is not handled by a leaf fallback in
/// [`ErrorMode::Fallback`](crate::ErrorMode::Fallback)), the entire `ErrorBoundary` subtree is
/// replaced once with `fallback` without aborting the surrounding page or repeating fallback
/// markup on every failing leaf. [`SsrError::Aborted`] and [`SsrError::Limit`] still propagate.
pub fn error_boundary(fallback: impl Into<Html>, child: impl Into<Html>) -> Html {
  Html::ErrorBoundary(Box::new(fallback.into()), Box::new(child.into()))
}
boundary_helpers!(blocking, try_blocking, try_blocking_with_fallback, |efb, fut| Html::Blocking(efb.map(Box::new), fut));
pub fn postpone(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>) -> Html {
  postpone_with_fallback(key, loading, None)
}
pub fn postpone_with_fallback(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>, error_fallback: Option<Html>) -> Html {
  Html::Postponed(key.into(), Box::new(loading.into()), error_fallback.map(Box::new))
}
pub fn try_defer_payload<E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<DeferredPayload, E>> + Send + 'static) -> Html {
  Html::DeferredData(key.into(), Box::pin(async move { fut.await.map_err(Into::into) }))
}
pub fn defer_payload(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = DeferredPayload> + Send + 'static) -> Html {
  try_defer_payload(key, async move { Ok::<DeferredPayload, SsrError>(fut.await) })
}
macro_rules! defer_helpers {
  ($(#[$meta:meta])* $plain:ident, $try_fn:ident $(< $t:ident : $b1:ident + $b2:ident + 'static >)?, $in_ty:ty, |$v:ident| $map:expr) => {
    $(#[$meta])*
    pub fn $plain $(<$t: $b1 + $b2 + 'static>)? (key: impl Into<Cow<'static, str>>, fut: impl Future<Output = $in_ty> + Send + 'static) -> Html {
      $try_fn(key, async move { Ok::<$in_ty, SsrError>(fut.await) })
    }
    $(#[$meta])*
    pub fn $try_fn<$($t: $b1 + $b2 + 'static,)? E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<$in_ty, E>> + Send + 'static) -> Html {
      try_defer_payload(key, async move {
        let $v = fut.await.map_err(Into::into)?;
        $map
      })
    }
  };
}
defer_helpers!(defer_bytes, try_defer_bytes, Vec<u8>, |v| Ok::<_, SsrError>(DeferredPayload::Bytes(v)));
defer_helpers!(defer_postcard, try_defer_postcard<T: Serialize + Send + 'static>, T, |v| postcard::to_allocvec(&v).map(DeferredPayload::Bytes).map_err(|e| SsrError::Codec(e.to_string())));
defer_helpers!(#[cfg(feature = "json")] defer_json, try_defer_json<T: Serialize + Send + 'static>, T, |v| serde_json::to_string(&v).map(DeferredPayload::Json).map_err(|e| SsrError::Codec(e.to_string())));
impl Html {
  #[inline]
  pub fn attr(mut self, k: impl Into<Cow<'static, str>>, v: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Element(_, a, _) | Html::HtmlAttrs(a) | Html::BodyAttrs(a) = &mut self {
      a.push((k.into(), v.into()));
    }
    self
  }
  #[inline]
  pub fn child(mut self, c: impl Into<Html>) -> Self {
    if let Html::Element(_, _, v) | Html::Fragment(v) = &mut self {
      v.push(c.into());
    }
    self
  }
  #[inline]
  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Html>>) -> Self {
    if let Html::Element(_, _, c) | Html::Fragment(c) = &mut self {
      c.extend(items.into_iter().map(Into::into));
    }
    self
  }
  #[inline]
  pub fn text(self, s: impl Into<Cow<'static, str>>) -> Self {
    self.child(Html::Text(s.into()))
  }
  pub fn module_url(mut self, url: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Island(island) = &mut self {
      island.module_url = Some(url.into());
    }
    self
  }
  pub fn directive(mut self, directive: ClientDirective) -> Self {
    match &mut self {
      Html::Island(island) => island.directive = Some(directive),
      Html::ServerIsland(island) => island.directive = Some(directive),
      _ => {}
    }
    self
  }
  pub fn endpoint(mut self, url: impl Into<Cow<'static, str>>) -> Self {
    if let Html::ServerIsland(island) = &mut self {
      island.endpoint = Some(url.into());
    }
    self
  }
  pub fn fallback(mut self, fb: impl Into<Html>) -> Self {
    match &mut self {
      Html::Island(island) => island.fallback = Some(fb.into()),
      Html::ServerIsland(island) => island.fallback = fb.into(),
      _ => {}
    }
    self
  }
  /// Attaches a named static slot child to a [`Html::ServerIsland`].
  pub fn slot(mut self, name: impl Into<Cow<'static, str>>, content: impl Into<Html>) -> Self {
    if let Html::ServerIsland(island) = &mut self {
      island.slots.push((name.into(), content.into()));
    }
    self
  }
  /// Attaches a default (`"default"`) static slot child to a [`Html::ServerIsland`].
  pub fn slot_default(self, content: impl Into<Html>) -> Self {
    self.slot("default", content)
  }
}
pub trait IntoHtml {
  type Output;
  fn into_html(self) -> Self::Output;
}
