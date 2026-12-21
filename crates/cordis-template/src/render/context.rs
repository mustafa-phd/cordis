use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use cordis_ssr::{
    ClientDirective, RenderOptions, write_escaped_attr, write_escaped_script_json,
    write_escaped_style, write_escaped_template, write_escaped_text,
    write_island_open_with_encoded_props,
};
use futures_util::future::BoxFuture;

use crate::error::TemplateError;
use crate::ir::ComponentLibrary;
use crate::vm::{HostRegistry, VmLimits};

/// Default maximum nested component rendering depth to prevent infinite recursion.
pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;

/// Async slot producer callback returning rendered HTML for a named or default slot.
pub type AsyncSlotProducer =
    Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

/// Runtime rendering context shared across buffered and streaming template renders.
#[derive(Clone)]
pub struct RenderContext {
    /// O(1) registry of compiled child components.
    pub components: Arc<ComponentLibrary>,
    /// Allowlisted host function registry for frontmatter and template expressions.
    pub hosts: Arc<HostRegistry>,
    /// Deterministic VM resource limits.
    pub limits: VmLimits,
    /// `cordis-ssr` streaming and error-handling options.
    pub options: RenderOptions,
    /// Maximum nested component invocation depth.
    pub max_component_depth: usize,
    /// Optional O(1) map of async slot producers keyed by slot name (`""` for default slot).
    pub async_slots: HashMap<String, AsyncSlotProducer>,
}

impl Default for RenderContext {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderContext {
    /// Creates a [`RenderContext`] with empty component/host registries and default options.
    pub fn new() -> Self {
        Self {
            components: Arc::new(ComponentLibrary::new()),
            hosts: Arc::new(HostRegistry::new()),
            limits: VmLimits::default(),
            options: RenderOptions::default(),
            max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
            async_slots: HashMap::new(),
        }
    }

    /// Sets the [`ComponentLibrary`].
    pub fn with_components(mut self, components: Arc<ComponentLibrary>) -> Self {
        self.components = components;
        self
    }

    /// Sets the [`HostRegistry`].
    pub fn with_hosts(mut self, hosts: Arc<HostRegistry>) -> Self {
        self.hosts = hosts;
        self
    }

    /// Sets deterministic [`VmLimits`].
    pub fn with_limits(mut self, limits: VmLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets [`cordis_ssr::RenderOptions`].
    pub fn with_options(mut self, options: RenderOptions) -> Self {
        self.options = options;
        self
    }

    /// Registers an async slot producer under `slot_name` (`""` for default slot).
    pub fn with_async_slot<F, Fut>(mut self, slot_name: impl Into<String>, producer: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
    {
        self.async_slots
            .insert(slot_name.into(), Arc::new(move || Box::pin(producer())));
        self
    }
}

/// Ordered output segment produced while evaluating flat template IR.
pub(super) enum OutputSegment {
    Ready(String),
    Pending {
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    },
}

/// Output sink for IR evaluation: writes directly into a pre-sized `String` for synchronous
/// renders, or collects ready/pending segments for streaming renders.
pub(super) enum RenderSink<'a> {
    Direct(&'a mut String),
    Segments {
        segments: &'a mut Vec<OutputSegment>,
        initial_capacity: usize,
    },
}

impl<'a> RenderSink<'a> {
    #[inline]
    pub(super) fn segments(segments: &'a mut Vec<OutputSegment>, initial_capacity: usize) -> Self {
        Self::Segments {
            segments,
            initial_capacity,
        }
    }
}

impl RenderSink<'_> {
    #[inline]
    fn target_buf(&mut self) -> &mut String {
        match self {
            Self::Direct(out) => out,
            Self::Segments {
                segments,
                initial_capacity,
            } => {
                if !matches!(segments.last(), Some(OutputSegment::Ready(_))) {
                    let cap = std::mem::take(initial_capacity);
                    segments.push(OutputSegment::Ready(String::with_capacity(cap)));
                }
                match segments.last_mut() {
                    Some(OutputSegment::Ready(buf)) => buf,
                    _ => unreachable!(),
                }
            }
        }
    }

    #[inline]
    pub(super) fn push_str(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        match self {
            Self::Direct(out) => out.push_str(text),
            Self::Segments {
                segments,
                initial_capacity,
            } => push_ready(segments, initial_capacity, text),
        }
    }

    #[inline]
    pub(super) fn push_escaped_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        write_escaped_text(text, self.target_buf());
    }

    #[inline]
    pub(super) fn push_escaped_attr(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        write_escaped_attr(text, self.target_buf());
    }

    #[inline]
    pub(super) fn push_escaped_style(&mut self, css: &str) {
        if css.is_empty() {
            return;
        }
        write_escaped_style(css, self.target_buf());
    }

    #[inline]
    pub(super) fn push_escaped_template(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        write_escaped_template(text, self.target_buf());
    }

    #[inline]
    pub(super) fn push_escaped_script_json(&mut self, json: &str) {
        if json.is_empty() {
            return;
        }
        write_escaped_script_json(json, self.target_buf());
    }

    #[inline]
    pub(super) fn push_island_open(
        &mut self,
        name: &str,
        encoded_props: &str,
        directive: Option<&ClientDirective>,
    ) {
        write_island_open_with_encoded_props(name, encoded_props, directive, self.target_buf());
    }

    pub(super) fn push_pending(
        &mut self,
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    ) -> Result<(), TemplateError> {
        match self {
            Self::Direct(_) => Err(TemplateError::Render(
                "template contains async slots; use render_to_string_async or render_stream"
                    .to_owned(),
            )),
            Self::Segments { segments, .. } => {
                segments.push(OutputSegment::Pending { fallback, fut });
                Ok(())
            }
        }
    }
}

impl fmt::Write for RenderSink<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

pub(super) fn push_ready(
    segments: &mut Vec<OutputSegment>,
    initial_capacity: &mut usize,
    text: &str,
) {
    if text.is_empty() {
        return;
    }
    if let Some(OutputSegment::Ready(prev)) = segments.last_mut() {
        prev.push_str(text);
    } else {
        let cap = std::mem::take(initial_capacity);
        if cap > text.len() {
            let mut buf = String::with_capacity(cap);
            buf.push_str(text);
            segments.push(OutputSegment::Ready(buf));
        } else {
            segments.push(OutputSegment::Ready(text.to_owned()));
        }
    }
}
