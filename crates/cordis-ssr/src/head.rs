//! `RenderHead` plugin hook and O(1) keyed head deduplication.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::html::{Html, document, h};
use crate::wasm::HeadElement;

/// Canonical key for O(1) head tag deduplication (zero `regex`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum HeadKey {
    /// `<title>`
    Title,
    /// `<meta charset="...">`
    MetaCharset,
    /// `<meta name="...">` (ASCII-lowercased)
    MetaName(String),
    /// `<meta property="...">` (ASCII-lowercased)
    MetaProperty(String),
    /// `<link rel="canonical" ...>`
    LinkCanonical,
    /// `<link rel="stylesheet" href="...">`
    LinkStylesheet(String),
    /// `<link rel="modulepreload" href="...">`
    LinkModulePreload(String),
    /// `<link rel="preload" href="..." as="...">`
    LinkPreload {
        href: String,
        as_type: Option<String>,
    },
}

impl HeadKey {
    #[inline]
    pub(crate) fn is_emit_once(&self) -> bool {
        matches!(
            self,
            Self::LinkStylesheet(_) | Self::LinkModulePreload(_) | Self::LinkPreload { .. }
        )
    }
}

/// Computes the canonical deduplication key for a head [`Html`] node without
/// regular expressions.
pub(crate) fn head_key(node: &Html) -> Option<HeadKey> {
    let Html::Element(e) = node else {
        return None;
    };
    if e.tag.eq_ignore_ascii_case("title") {
        return Some(HeadKey::Title);
    }
    if e.tag.eq_ignore_ascii_case("meta") {
        let mut name: Option<&str> = None;
        let mut property: Option<&str> = None;
        for (attr_name, attr_val) in &e.attrs {
            if attr_name.eq_ignore_ascii_case("charset") {
                return Some(HeadKey::MetaCharset);
            }
            if attr_name.eq_ignore_ascii_case("name") {
                if let Some(v) = attr_val {
                    name = Some(v.as_ref());
                }
            } else if attr_name.eq_ignore_ascii_case("property")
                && let Some(v) = attr_val
            {
                property = Some(v.as_ref());
            }
        }
        if let Some(n) = name {
            return Some(HeadKey::MetaName(n.to_ascii_lowercase()));
        }
        if let Some(p) = property {
            return Some(HeadKey::MetaProperty(p.to_ascii_lowercase()));
        }
        return None;
    }
    if e.tag.eq_ignore_ascii_case("link") {
        let mut rel: Option<&str> = None;
        let mut href: Option<&str> = None;
        let mut as_type: Option<&str> = None;
        for (attr_name, attr_val) in &e.attrs {
            if attr_name.eq_ignore_ascii_case("rel") {
                if let Some(v) = attr_val {
                    rel = Some(v.as_ref());
                }
            } else if attr_name.eq_ignore_ascii_case("href") {
                if let Some(v) = attr_val {
                    href = Some(v.as_ref());
                }
            } else if attr_name.eq_ignore_ascii_case("as")
                && let Some(v) = attr_val
            {
                as_type = Some(v.as_ref());
            }
        }
        if let Some(r) = rel {
            if r.eq_ignore_ascii_case("canonical") {
                return Some(HeadKey::LinkCanonical);
            }
            if let Some(u) = href {
                if r.eq_ignore_ascii_case("stylesheet") {
                    return Some(HeadKey::LinkStylesheet(u.to_owned()));
                }
                if r.eq_ignore_ascii_case("modulepreload") {
                    return Some(HeadKey::LinkModulePreload(u.to_owned()));
                }
                if r.eq_ignore_ascii_case("preload") {
                    return Some(HeadKey::LinkPreload {
                        href: u.to_owned(),
                        as_type: as_type.map(str::to_ascii_lowercase),
                    });
                }
            }
        }
    }
    None
}

/// O(1) hash-indexed head node collector that replaces earlier singleton
/// metadata tags in place (preserving deterministic order) and emits duplicate
/// `stylesheet`, `modulepreload`, and `preload` `<link>` tags at most once.
#[derive(Default)]
pub(crate) struct HeadCollector {
    nodes: Vec<Html>,
    index: HashMap<HeadKey, usize>,
}

impl HeadCollector {
    #[inline]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub(crate) fn push(&mut self, node: Html) {
        match node {
            Html::Empty => {}
            Html::Fragment(items) | Html::Head(items) => {
                for item in items {
                    self.push(item);
                }
            }
            other => {
                if let Some(key) = head_key(&other) {
                    if key.is_emit_once() {
                        if self.index.contains_key(&key) {
                            return;
                        }
                        let idx = self.nodes.len();
                        self.index.insert(key, idx);
                        self.nodes.push(other);
                    } else if let Some(&idx) = self.index.get(&key) {
                        self.nodes[idx] = other;
                    } else {
                        let idx = self.nodes.len();
                        self.index.insert(key, idx);
                        self.nodes.push(other);
                    }
                } else {
                    self.nodes.push(other);
                }
            }
        }
    }

    pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
        for item in items {
            self.push(item);
        }
    }

    /// Records all collected emit-once head keys (`stylesheet`, `modulepreload`,
    /// `preload`) into `emitted`.
    pub(crate) fn record_emit_once(&self, emitted: &mut HashSet<HeadKey>) {
        for key in self.index.keys() {
            if key.is_emit_once() {
                emitted.insert(key.clone());
            }
        }
    }

    /// Consumes the collector into deduplicated head nodes, skipping any
    /// emit-once link whose key was already emitted in `emitted` (and recording
    /// newly emitted keys).
    pub(crate) fn into_vec_filtering_emit_once(self, emitted: &mut HashSet<HeadKey>) -> Vec<Html> {
        let mut out = Vec::with_capacity(self.nodes.len());
        for node in self.nodes {
            if let Some(key) = head_key(&node)
                && key.is_emit_once()
                && !emitted.insert(key)
            {
                continue;
            }
            out.push(node);
        }
        out
    }

    #[inline]
    pub(crate) fn into_vec(self) -> Vec<Html> {
        self.nodes
    }
}

/// Computes the canonical deduplication key for a [`HeadElement`] without
/// regular expressions.
fn head_element_key(element: &HeadElement) -> Option<HeadKey> {
    match element {
        HeadElement::Meta { name, .. } => Some(HeadKey::MetaName(name.to_ascii_lowercase())),
        HeadElement::Link { rel, href } => {
            if rel.eq_ignore_ascii_case("canonical") {
                Some(HeadKey::LinkCanonical)
            } else if rel.eq_ignore_ascii_case("stylesheet") {
                Some(HeadKey::LinkStylesheet(href.clone()))
            } else if rel.eq_ignore_ascii_case("modulepreload") {
                Some(HeadKey::LinkModulePreload(href.clone()))
            } else if rel.eq_ignore_ascii_case("preload") {
                Some(HeadKey::LinkPreload {
                    href: href.clone(),
                    as_type: None,
                })
            } else {
                None
            }
        }
        HeadElement::Style(_) => None,
    }
}

/// Deduplicates a sequence of head [`Html`] nodes in O(1) per node.
///
/// Later singleton metadata tags (`<title>`, `<meta charset>`, `<meta name>`,
/// `<meta property>`, `<link rel="canonical">`) replace earlier entries in place
/// while duplicate `<link rel="stylesheet">`, `<link rel="modulepreload">`, and
/// `<link rel="preload">` tags are emitted once.
pub fn dedupe_head_nodes(items: impl IntoIterator<Item = Html>) -> Vec<Html> {
    let mut collector = HeadCollector::new();
    collector.extend(items);
    collector.into_vec()
}

/// Deduplicates a sequence of [`HeadElement`] values in O(1) per element using
/// the same canonical [`HeadKey`] rules as [`dedupe_head_nodes`].
///
/// Later `<meta name="...">` (ASCII case-insensitive) and `<link rel="canonical">`
/// entries replace earlier entries in place, duplicate `stylesheet`, `modulepreload`,
/// and `preload` `<link>` entries are emitted once, and `<style>` blocks are
/// preserved in order.
pub fn dedupe_head_elements(items: impl IntoIterator<Item = HeadElement>) -> Vec<HeadElement> {
    let iter = items.into_iter();
    let (lower, _) = iter.size_hint();
    let mut out = Vec::with_capacity(lower);
    let mut index: HashMap<HeadKey, usize> = HashMap::new();
    for element in iter {
        if let Some(key) = head_element_key(&element) {
            if key.is_emit_once() {
                if index.contains_key(&key) {
                    continue;
                }
                let idx = out.len();
                index.insert(key, idx);
                out.push(element);
            } else if let Some(&idx) = index.get(&key) {
                out[idx] = element;
            } else {
                let idx = out.len();
                index.insert(key, idx);
                out.push(element);
            }
        } else {
            out.push(element);
        }
    }
    out
}

/// Event name for the `RenderHead` hook.
pub const RENDER_HEAD_EVENT: &str = "ssr/head";

/// Page metadata passed to [`RenderHead`] hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInfo {
    /// Request path (e.g. `"/dashboard"`).
    pub path: String,
    /// Document `<title>` text (escaped automatically when rendered).
    pub title: String,
}

impl PageInfo {
    /// Creates a new [`PageInfo`].
    #[inline]
    pub fn new(path: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            title: title.into(),
        }
    }
}

/// Plugin hook trait for contributing escaped [`Html`] nodes to the document `<head>`.
pub trait RenderHeadHook: Send + Sync {
    /// Returns head elements to inject for `info`.
    fn render_head(&self, info: &PageInfo) -> Vec<Html>;
}

/// Async plugin hook trait for contributing escaped [`Html`] nodes to the document `<head>`.
pub trait AsyncRenderHeadHook: Send + Sync {
    /// Asynchronously returns head elements to inject for `info`.
    fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>>;
}

struct FnHeadHook<F>(F);

impl<F> RenderHeadHook for FnHeadHook<F>
where
    F: Fn(&PageInfo) -> Vec<Html> + Send + Sync,
{
    fn render_head(&self, info: &PageInfo) -> Vec<Html> {
        (self.0)(info)
    }
}

struct FnAsyncHeadHook<F>(F);

impl<F, Fut> AsyncRenderHeadHook for FnAsyncHeadHook<F>
where
    F: Fn(&PageInfo) -> Fut + Send + Sync,
    Fut: Future<Output = Vec<Html>> + Send + 'static,
{
    fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>> {
        Box::pin((self.0)(info))
    }
}

enum HeadHookEntry {
    Sync(Box<dyn RenderHeadHook>),
    Async(Box<dyn AsyncRenderHeadHook>),
}

/// Ordered registry of synchronous [`RenderHeadHook`] and asynchronous
/// [`AsyncRenderHeadHook`] contributors.
#[derive(Default)]
pub struct RenderHead {
    hooks: Vec<HeadHookEntry>,
}

impl RenderHead {
    /// Creates an empty [`RenderHead`] registry.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a [`RenderHeadHook`] implementation. Hooks execute in registration order.
    pub fn register(&mut self, hook: impl RenderHeadHook + 'static) -> &mut Self {
        self.hooks.push(HeadHookEntry::Sync(Box::new(hook)));
        self
    }

    /// Registers a closure as a [`RenderHeadHook`]. Hooks execute in registration order.
    pub fn register_fn<F>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static,
    {
        self.hooks
            .push(HeadHookEntry::Sync(Box::new(FnHeadHook(f))));
        self
    }

    /// Registers an [`AsyncRenderHeadHook`] implementation. Sync and async hooks share a
    /// single ordered list and execute in registration order during [`Self::collect_async`]
    /// and [`Self::document_async`].
    pub fn register_async(&mut self, hook: impl AsyncRenderHeadHook + 'static) -> &mut Self {
        self.hooks.push(HeadHookEntry::Async(Box::new(hook)));
        self
    }

    /// Registers an async closure as an [`AsyncRenderHeadHook`]. Sync and async hooks share
    /// a single ordered list and execute in registration order during [`Self::collect_async`]
    /// and [`Self::document_async`].
    pub fn register_async_fn<F, Fut>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&PageInfo) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<Html>> + Send + 'static,
    {
        self.hooks
            .push(HeadHookEntry::Async(Box::new(FnAsyncHeadHook(f))));
        self
    }

    /// Collects all synchronously injected head nodes in hook registration order,
    /// deduplicating canonical head keys in O(1) time with zero async overhead.
    ///
    /// Async hooks registered via [`Self::register_async`] or [`Self::register_async_fn`]
    /// are skipped; use [`Self::collect_async`] to execute both sync and async hooks.
    pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
        let mut collector = HeadCollector::new();
        for entry in &self.hooks {
            if let HeadHookEntry::Sync(hook) = entry {
                collector.extend(hook.render_head(info));
            }
        }
        collector.into_vec()
    }

    /// Collects all injected head nodes from both synchronous and asynchronous hooks in
    /// deterministic registration order, deduplicating canonical head keys in O(1) time.
    pub async fn collect_async(&self, info: &PageInfo) -> Vec<Html> {
        let mut collector = HeadCollector::new();
        for entry in &self.hooks {
            match entry {
                HeadHookEntry::Sync(hook) => collector.extend(hook.render_head(info)),
                HeadHookEntry::Async(hook) => {
                    collector.extend(hook.render_head_async(info).await);
                }
            }
        }
        collector.into_vec()
    }

    /// Builds a full HTML5 document containing standard UTF-8/viewport meta tags,
    /// the escaped `<title>`, all registered synchronous [`RenderHead`] nodes deduplicated
    /// by canonical key in deterministic order, and `body`.
    ///
    /// Async hooks are skipped on the synchronous path; use [`Self::document_async`] to
    /// execute both sync and async hooks.
    pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
        let mut collector = HeadCollector::new();
        collector.push(h("meta").attr("charset", "utf-8"));
        collector.push(
            h("meta")
                .attr("name", "viewport")
                .attr("content", "width=device-width, initial-scale=1"),
        );
        collector.push(h("title").text(info.title.clone()));
        for entry in &self.hooks {
            if let HeadHookEntry::Sync(hook) = entry {
                collector.extend(hook.render_head(info));
            }
        }
        let head = h("head").children(collector.into_vec());
        document(lang, head, body)
    }

    /// Builds a full HTML5 document containing standard UTF-8/viewport meta tags,
    /// the escaped `<title>`, all registered synchronous and asynchronous [`RenderHead`]
    /// nodes deduplicated by canonical key in deterministic registration order, and `body`.
    pub async fn document_async(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
        let mut collector = HeadCollector::new();
        collector.push(h("meta").attr("charset", "utf-8"));
        collector.push(
            h("meta")
                .attr("name", "viewport")
                .attr("content", "width=device-width, initial-scale=1"),
        );
        collector.push(h("title").text(info.title.clone()));
        for entry in &self.hooks {
            match entry {
                HeadHookEntry::Sync(hook) => collector.extend(hook.render_head(info)),
                HeadHookEntry::Async(hook) => {
                    collector.extend(hook.render_head_async(info).await);
                }
            }
        }
        let head = h("head").children(collector.into_vec());
        document(lang, head, body)
    }
}
