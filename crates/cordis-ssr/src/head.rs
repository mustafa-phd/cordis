//! `RenderHead` plugin hook for injecting escaped head elements in deterministic order.

use serde::{Deserialize, Serialize};

use crate::html::{Html, document, h};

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

struct FnHeadHook<F>(F);

impl<F> RenderHeadHook for FnHeadHook<F>
where
    F: Fn(&PageInfo) -> Vec<Html> + Send + Sync,
{
    fn render_head(&self, info: &PageInfo) -> Vec<Html> {
        (self.0)(info)
    }
}

/// Ordered registry of [`RenderHeadHook`] contributors.
#[derive(Default)]
pub struct RenderHead {
    hooks: Vec<Box<dyn RenderHeadHook>>,
}

impl RenderHead {
    /// Creates an empty [`RenderHead`] registry.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a [`RenderHeadHook`] implementation. Hooks execute in registration order.
    pub fn register(&mut self, hook: impl RenderHeadHook + 'static) -> &mut Self {
        self.hooks.push(Box::new(hook));
        self
    }

    /// Registers a closure as a [`RenderHeadHook`]. Hooks execute in registration order.
    pub fn register_fn<F>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static,
    {
        self.hooks.push(Box::new(FnHeadHook(f)));
        self
    }

    /// Collects all injected head nodes in hook registration order.
    pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
        let mut out = Vec::new();
        for hook in &self.hooks {
            out.extend(hook.render_head(info));
        }
        out
    }

    /// Builds a full HTML5 document containing standard UTF-8/viewport meta tags,
    /// the escaped `<title>`, all registered [`RenderHead`] nodes in order, and `body`.
    pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
        let head = h("head")
            .child(h("meta").attr("charset", "utf-8"))
            .child(
                h("meta")
                    .attr("name", "viewport")
                    .attr("content", "width=device-width, initial-scale=1"),
            )
            .child(h("title").text(info.title.clone()))
            .children(self.collect(info));
        document(lang, head, body)
    }
}
