//! Astro-style template manager core plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

pub mod cache;
pub mod css;
pub mod ir;
pub mod parser;
pub mod render;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub mod server;
pub mod service;
pub mod vm;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

pub use cache::{
    CacheUpdateOutcome, SignedTemplateBundle, TEMPLATE_BUNDLE_CONTEXT, TEMPLATE_BUNDLE_VERSION,
    TemplateCache, TemplateId, TemplateTrustStore,
};
pub use codec::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_bounded,
    from_postcard_with_limits, from_postcard_with_max_depth,
};
pub use cordis_ssr::{
    ClientDirective, VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template,
    escape_text, is_void_tag, sanitize_srcset_attr, sanitize_url_attr,
};
pub use css::{derive_scope_attr, scope_css};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, ConditionalBranch, DEFAULT_SLOT, IrOp,
    PropArg, PropBinding, PropSchema, SlotSchema, TEMPLATE_HASH_DOMAIN, TemplateCompiler,
    attr_sanitizer, compute_template_hash, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr,
    is_url_attr,
};
pub use parser::{
    AttrPart, DEFAULT_MAX_HTML_DEPTH, DEFAULT_MAX_PARSE_DEPTH, FrontmatterSplit, IfBranch,
    ParsedAttr, RawTextPart, TemplateNode, is_component_tag, parse_template_body,
    parse_template_body_with_limit, split_frontmatter, valid_name, valid_tag_name,
};
pub use render::{
    AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream,
    render_to_ssr_document, render_to_ssr_document_async, render_to_ssr_html,
    render_to_ssr_html_with_head, render_to_ssr_html_with_head_async, render_to_string,
    render_to_string_async, render_via_ssr_document_stream, render_via_ssr_document_stream_async,
    render_via_ssr_stream, render_via_ssr_string,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server::{
    TemplateStreamRouteBuilder, mount_template_route, mount_template_stream_route,
    mount_template_stream_route_with_context, mount_template_stream_route_with_head,
};
pub use service::{
    TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateInterceptMeta, TemplateRequest,
    TemplateResponse, TemplateService, template_component, template_component_with_config,
};
pub use value::TemplateValue;
pub use vm::{
    BytecodeCache, BytecodeChunk, DEFAULT_BYTECODE_CACHE_CAPACITY, HostFn, HostRegistry, Op,
    TemplateImport, VmBudget, VmFrame, VmLimits, compile_expression, compile_frontmatter,
    compile_frontmatter_with_prebound, eval_expression, eval_expression_with_budget, execute_chunk,
    execute_chunk_with_budget, hash_frontmatter, normalize_frontmatter,
};
#[cfg(not(target_arch = "wasm32"))]
pub use watcher::{
    DEFAULT_TEMPLATE_DEBOUNCE_MS, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher,
    is_template_path,
};

/// Structured diagnostics and error types for `cordis-template`.
pub mod error {
    use std::fmt;

    use cordis_core::integrity::IntegrityError;
    use serde::{Deserialize, Serialize};

    /// 1-based source location for parser, compiler, and VM diagnostics.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct SourceSpan {
        pub line: usize,
        pub column: usize,
        pub offset: usize,
    }

    impl SourceSpan {
        #[inline]
        pub const fn new(line: usize, column: usize, offset: usize) -> Self {
            Self {
                line,
                column,
                offset,
            }
        }

        /// Computes the 1-based line and column for a byte `offset` in `source`.
        pub fn from_offset(source: &str, offset: usize) -> Self {
            let clamped = offset.min(source.len());
            let (mut line, mut column) = (1usize, 1usize);
            for &b in &source.as_bytes()[..clamped] {
                if b == b'\n' {
                    line += 1;
                    column = 1;
                } else {
                    column += 1;
                }
            }
            Self {
                line,
                column,
                offset: clamped,
            }
        }
    }

    impl fmt::Display for SourceSpan {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}:{}", self.line, self.column)
        }
    }

    /// Precomputed line-start byte offsets for O(log L) [`SourceSpan`] resolution.
    #[derive(Debug, Clone)]
    #[doc(hidden)]
    pub struct LineIndex {
        line_starts: Vec<usize>,
        source_len: usize,
    }

    impl LineIndex {
        #[doc(hidden)]
        pub fn new(source: &str) -> Self {
            let bytes = source.as_bytes();
            let mut line_starts = Vec::with_capacity(bytes.len() / 32 + 1);
            line_starts.push(0);
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'\n' {
                    line_starts.push(i + 1);
                }
            }
            Self {
                line_starts,
                source_len: bytes.len(),
            }
        }

        #[inline]
        #[doc(hidden)]
        pub fn span_at(&self, offset: usize) -> SourceSpan {
            let clamped = offset.min(self.source_len);
            let idx = self
                .line_starts
                .partition_point(|&start| start <= clamped)
                .saturating_sub(1);
            SourceSpan {
                line: idx + 1,
                column: (clamped - self.line_starts[idx]) + 1,
                offset: clamped,
            }
        }
    }

    /// Specific runtime limit or execution error produced by the frontmatter bytecode VM.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum VmErrorKind {
        FuelExhausted { limit: u64 },
        DepthExceeded { limit: usize },
        LoopLimitExceeded { limit: usize },
        AllocationLimitExceeded { limit: usize },
        UnknownHostFunction(String),
        HostCallFailed(String),
        TypeMismatch(String),
        DivisionByZero,
        ConstReassignment(String),
        UndefinedVariable(String),
        InvalidBytecode(String),
    }

    impl fmt::Display for VmErrorKind {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::FuelExhausted { limit } => {
                    write!(f, "instruction fuel exhausted (limit: {limit})")
                }
                Self::DepthExceeded { limit } => {
                    write!(f, "maximum nesting depth exceeded (limit: {limit})")
                }
                Self::LoopLimitExceeded { limit } => {
                    write!(f, "maximum loop iterations exceeded (limit: {limit})")
                }
                Self::AllocationLimitExceeded { limit } => {
                    write!(f, "maximum allocation budget exceeded (limit: {limit})")
                }
                Self::UnknownHostFunction(name) => {
                    write!(f, "host function `{name}` is not allowlisted")
                }
                Self::HostCallFailed(msg) => write!(f, "host call failed: {msg}"),
                Self::TypeMismatch(msg) => write!(f, "type mismatch: {msg}"),
                Self::DivisionByZero => f.write_str("division or modulo by zero"),
                Self::ConstReassignment(name) => {
                    write!(f, "cannot reassign immutable const binding `{name}`")
                }
                Self::UndefinedVariable(name) => write!(f, "undefined variable `{name}`"),
                Self::InvalidBytecode(msg) => write!(f, "invalid bytecode: {msg}"),
            }
        }
    }

    /// Unified error type for parsing, compilation, VM execution, rendering, caching, and integrity.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TemplateError {
        Parse { message: String, span: SourceSpan },
        Compile { message: String, span: SourceSpan },
        Vm { kind: VmErrorKind, span: SourceSpan },
        Render(String),
        Cache(String),
        Integrity(IntegrityError),
        Codec(String),
    }

    impl TemplateError {
        #[inline]
        pub fn parse(message: impl Into<String>, span: SourceSpan) -> Self {
            Self::Parse {
                message: message.into(),
                span,
            }
        }

        #[inline]
        pub fn compile(message: impl Into<String>, span: SourceSpan) -> Self {
            Self::Compile {
                message: message.into(),
                span,
            }
        }

        #[inline]
        pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
            Self::Vm { kind, span }
        }

        #[inline]
        pub const fn span(&self) -> Option<SourceSpan> {
            match self {
                Self::Parse { span, .. } | Self::Compile { span, .. } | Self::Vm { span, .. } => {
                    Some(*span)
                }
                Self::Render(_) | Self::Cache(_) | Self::Integrity(_) | Self::Codec(_) => None,
            }
        }
    }

    impl fmt::Display for TemplateError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Parse { message, span } => {
                    write!(f, "template parse error at {span}: {message}")
                }
                Self::Compile { message, span } => {
                    write!(f, "template compile error at {span}: {message}")
                }
                Self::Vm { kind, span } => write!(f, "template VM error at {span}: {kind}"),
                Self::Render(msg) => write!(f, "template render error: {msg}"),
                Self::Cache(msg) => write!(f, "template cache error: {msg}"),
                Self::Integrity(err) => write!(f, "template integrity error: {err}"),
                Self::Codec(msg) => write!(f, "template codec error: {msg}"),
            }
        }
    }

    impl std::error::Error for TemplateError {}

    impl From<IntegrityError> for TemplateError {
        fn from(err: IntegrityError) -> Self {
            Self::Integrity(err)
        }
    }

    impl From<postcard::Error> for TemplateError {
        fn from(err: postcard::Error) -> Self {
            Self::Codec(err.to_string())
        }
    }
}

/// Zero-dependency depth-bounded `postcard` deserialization helpers.
pub mod codec {
    use std::cell::Cell;
    use std::fmt;

    use serde::de::{
        self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
        VariantAccess, Visitor,
    };

    use crate::error::TemplateError;

    /// Default maximum raw byte length permitted when decoding `postcard` payloads (4 MiB).
    pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;

    /// Default maximum container/enum nesting depth permitted when decoding `postcard` payloads.
    pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;

    /// Decodes a `postcard` payload using [`DEFAULT_MAX_POSTCARD_BYTES`] and
    /// [`DEFAULT_MAX_POSTCARD_DEPTH`], rejecting oversized inputs and trailing bytes.
    pub fn from_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, TemplateError> {
        from_postcard_with_limits(
            bytes,
            DEFAULT_MAX_POSTCARD_BYTES,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )
    }

    /// Decodes a `postcard` payload with an explicit container/enum nesting depth limit
    /// and [`DEFAULT_MAX_POSTCARD_BYTES`], rejecting oversized inputs and trailing bytes
    /// with [`TemplateError::Codec`].
    pub fn from_postcard_with_max_depth<T: DeserializeOwned>(
        bytes: &[u8],
        max_depth: usize,
    ) -> Result<T, TemplateError> {
        from_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, max_depth)
    }

    /// Decodes a `postcard` payload with explicit raw byte-length and nesting-depth caps.
    ///
    /// Rejects `bytes.len() > max_bytes` with [`TemplateError::Codec`] in O(1) time before
    /// constructing `postcard::Deserializer` or performing any allocations.
    pub fn from_postcard_with_limits<T: DeserializeOwned>(
        bytes: &[u8],
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<T, TemplateError> {
        if bytes.len() > max_bytes {
            return Err(TemplateError::Codec(format!(
                "postcard payload length {} exceeds maximum {} bytes",
                bytes.len(),
                max_bytes
            )));
        }
        let mut inner = postcard::Deserializer::from_bytes(bytes);
        let state = DepthState {
            depth: Cell::new(0),
            max_depth,
            exceeded: Cell::new(false),
        };
        let value = T::deserialize(DepthDeser {
            inner: &mut inner,
            state: &state,
        })
        .map_err(|err| {
            if state.exceeded.get() {
                TemplateError::Codec(format!(
                    "postcard nesting depth exceeded limit ({max_depth})"
                ))
            } else {
                TemplateError::from(err)
            }
        })?;
        let remaining = inner.finalize().map_err(TemplateError::from)?;
        if !remaining.is_empty() {
            return Err(TemplateError::Codec(format!(
                "unexpected {} trailing byte(s) in postcard payload",
                remaining.len()
            )));
        }
        Ok(value)
    }

    struct DepthState {
        depth: Cell<usize>,
        max_depth: usize,
        exceeded: Cell<bool>,
    }

    impl DepthState {
        fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
            let cur = self.depth.get();
            if cur >= self.max_depth {
                self.exceeded.set(true);
                return Err(de::Error::custom("postcard nesting depth exceeded"));
            }
            self.depth.set(cur + 1);
            Ok(DepthGuard(self))
        }
    }

    struct DepthGuard<'a>(&'a DepthState);
    impl Drop for DepthGuard<'_> {
        fn drop(&mut self) {
            self.0.depth.set(self.0.depth.get().saturating_sub(1));
        }
    }

    struct DepthDeser<'a, D> {
        inner: D,
        state: &'a DepthState,
    }
    struct DepthVisitor<'a, V> {
        visitor: V,
        state: &'a DepthState,
    }
    struct DepthAccess<'a, A> {
        inner: A,
        state: &'a DepthState,
    }
    struct DepthSeed<'a, T> {
        seed: T,
        state: &'a DepthState,
    }

    macro_rules! fwd_deser_leaf {
        ($($method:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
            $(fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* visitor: V) -> Result<V::Value, Self::Error> {
                self.inner.$method($($arg,)* visitor)
            })*
        };
    }

    macro_rules! fwd_deser_nest {
        ($($method:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
            $(fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* visitor: V) -> Result<V::Value, Self::Error> {
                let _guard = self.state.enter::<Self::Error>()?;
                self.inner.$method($($arg,)* DepthVisitor { visitor, state: self.state })
            })*
        };
    }

    impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthDeser<'a, D> {
        type Error = D::Error;
        fn is_human_readable(&self) -> bool {
            self.inner.is_human_readable()
        }
        fwd_deser_leaf!(
            deserialize_bool(),
            deserialize_i8(),
            deserialize_i16(),
            deserialize_i32(),
            deserialize_i64(),
            deserialize_i128(),
            deserialize_u8(),
            deserialize_u16(),
            deserialize_u32(),
            deserialize_u64(),
            deserialize_u128(),
            deserialize_f32(),
            deserialize_f64(),
            deserialize_char(),
            deserialize_str(),
            deserialize_string(),
            deserialize_bytes(),
            deserialize_byte_buf(),
            deserialize_unit(),
            deserialize_unit_struct(name: &'static str),
            deserialize_identifier(),
        );
        fwd_deser_nest!(
            deserialize_any(),
            deserialize_option(),
            deserialize_newtype_struct(name: &'static str),
            deserialize_seq(),
            deserialize_tuple(len: usize),
            deserialize_tuple_struct(name: &'static str, len: usize),
            deserialize_map(),
            deserialize_struct(name: &'static str, fields: &'static [&'static str]),
            deserialize_enum(name: &'static str, variants: &'static [&'static str]),
            deserialize_ignored_any(),
        );
    }

    macro_rules! fwd_visit {
        ($($method:ident($($v:ident: $ty:ty)?)),* $(,)?) => {
            $(fn $method<E: de::Error>(self $(, $v: $ty)?) -> Result<Self::Value, E> {
                self.visitor.$method($($v)?)
            })*
        };
    }

    impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthVisitor<'a, V> {
        type Value = V::Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.visitor.expecting(f)
        }
        fwd_visit!(
            visit_bool(v: bool),
            visit_i8(v: i8),
            visit_i16(v: i16),
            visit_i32(v: i32),
            visit_i64(v: i64),
            visit_i128(v: i128),
            visit_u8(v: u8),
            visit_u16(v: u16),
            visit_u32(v: u32),
            visit_u64(v: u64),
            visit_u128(v: u128),
            visit_f32(v: f32),
            visit_f64(v: f64),
            visit_char(v: char),
            visit_str(v: &str),
            visit_borrowed_str(v: &'de str),
            visit_string(v: String),
            visit_bytes(v: &[u8]),
            visit_borrowed_bytes(v: &'de [u8]),
            visit_byte_buf(v: Vec<u8>),
            visit_none(),
            visit_unit(),
        );
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            self.visitor.visit_some(DepthDeser {
                inner: d,
                state: self.state,
            })
        }
        fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            self.visitor.visit_newtype_struct(DepthDeser {
                inner: d,
                state: self.state,
            })
        }
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
            self.visitor.visit_seq(DepthAccess {
                inner: seq,
                state: self.state,
            })
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            self.visitor.visit_map(DepthAccess {
                inner: map,
                state: self.state,
            })
        }
        fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
            self.visitor.visit_enum(DepthAccess {
                inner: data,
                state: self.state,
            })
        }
    }

    impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthAccess<'a, A> {
        type Error = A::Error;
        fn next_element_seed<T: DeserializeSeed<'de>>(
            &mut self,
            seed: T,
        ) -> Result<Option<T::Value>, Self::Error> {
            self.inner.next_element_seed(DepthSeed {
                seed,
                state: self.state,
            })
        }
        fn size_hint(&self) -> Option<usize> {
            self.inner.size_hint()
        }
    }

    impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthAccess<'a, A> {
        type Error = A::Error;
        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            self.inner.next_key_seed(DepthSeed {
                seed,
                state: self.state,
            })
        }
        fn next_value_seed<V: DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            self.inner.next_value_seed(DepthSeed {
                seed,
                state: self.state,
            })
        }
        fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(
            &mut self,
            kseed: K,
            vseed: V,
        ) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
            self.inner.next_entry_seed(
                DepthSeed {
                    seed: kseed,
                    state: self.state,
                },
                DepthSeed {
                    seed: vseed,
                    state: self.state,
                },
            )
        }
        fn size_hint(&self) -> Option<usize> {
            self.inner.size_hint()
        }
    }

    impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthAccess<'a, A> {
        type Error = A::Error;
        type Variant = DepthAccess<'a, A::Variant>;
        fn variant_seed<V: DeserializeSeed<'de>>(
            self,
            seed: V,
        ) -> Result<(V::Value, Self::Variant), Self::Error> {
            let (val, inner) = self.inner.variant_seed(DepthSeed {
                seed,
                state: self.state,
            })?;
            Ok((
                val,
                DepthAccess {
                    inner,
                    state: self.state,
                },
            ))
        }
    }

    impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthAccess<'a, A> {
        type Error = A::Error;
        fn unit_variant(self) -> Result<(), Self::Error> {
            self.inner.unit_variant()
        }
        fn newtype_variant_seed<T: DeserializeSeed<'de>>(
            self,
            seed: T,
        ) -> Result<T::Value, Self::Error> {
            self.inner.newtype_variant_seed(DepthSeed {
                seed,
                state: self.state,
            })
        }
        fn tuple_variant<V: Visitor<'de>>(
            self,
            len: usize,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            self.inner.tuple_variant(
                len,
                DepthVisitor {
                    visitor,
                    state: self.state,
                },
            )
        }
        fn struct_variant<V: Visitor<'de>>(
            self,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            self.inner.struct_variant(
                fields,
                DepthVisitor {
                    visitor,
                    state: self.state,
                },
            )
        }
    }

    impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthSeed<'a, T> {
        type Value = T::Value;
        fn deserialize<D: Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
            self.seed.deserialize(DepthDeser {
                inner,
                state: self.state,
            })
        }
    }
}

/// Native `postcard`-serializable value representation for frontmatter and component props.
pub mod value {
    use std::collections::HashMap;
    use std::fmt::{self, Write as _};

    use serde::{Deserialize, Serialize};

    use crate::codec::from_postcard_bounded;
    use crate::error::TemplateError;

    /// Dynamic template value shared between the frontmatter VM, compiled props, and `postcard` envelopes.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    pub enum TemplateValue {
        #[default]
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        String(String),
        List(Vec<TemplateValue>),
        Map(HashMap<String, TemplateValue>),
    }

    impl TemplateValue {
        pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
            postcard::to_allocvec(self).map_err(TemplateError::from)
        }

        pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
            from_postcard_bounded(bytes)
        }

        pub fn from_postcard_map(bytes: &[u8]) -> Result<HashMap<String, Self>, TemplateError> {
            from_postcard_bounded(bytes)
        }

        #[inline]
        pub fn is_truthy(&self) -> bool {
            match self {
                Self::Null => false,
                Self::Bool(b) => *b,
                Self::Int(n) => *n != 0,
                Self::Float(f) => *f != 0.0 && !f.is_nan(),
                Self::String(s) => !s.is_empty(),
                Self::List(items) => !items.is_empty(),
                Self::Map(entries) => !entries.is_empty(),
            }
        }

        pub fn to_display_string(&self) -> String {
            match self {
                Self::Null => String::new(),
                Self::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
                Self::Int(n) => n.to_string(),
                Self::Float(f) => f.to_string(),
                Self::String(s) => s.clone(),
                Self::List(_) | Self::Map(_) => self.to_json_string(),
            }
        }

        pub fn to_json_string(&self) -> String {
            let mut out = String::new();
            self.write_json(&mut out);
            out
        }

        /// Appends compact RFC 8259 JSON iteratively (safe on deeply nested trees).
        pub fn write_json(&self, out: &mut String) {
            enum Frame<'a> {
                List(std::slice::Iter<'a, TemplateValue>, bool),
                Map(
                    std::collections::hash_map::Iter<'a, String, TemplateValue>,
                    bool,
                ),
            }

            if !matches!(self, Self::List(_) | Self::Map(_)) {
                write_json_scalar(self, out);
                return;
            }

            let mut stack: Vec<Frame<'_>> = Vec::with_capacity(8);
            let mut cur = self;
            loop {
                match cur {
                    Self::List(items) => {
                        out.push('[');
                        stack.push(Frame::List(items.iter(), true));
                    }
                    Self::Map(entries) => {
                        out.push('{');
                        stack.push(Frame::Map(entries.iter(), true));
                    }
                    scalar => write_json_scalar(scalar, out),
                }
                loop {
                    match stack.last_mut() {
                        None => return,
                        Some(Frame::List(iter, first)) => {
                            if let Some(item) = iter.next() {
                                if !std::mem::replace(first, false) {
                                    out.push(',');
                                }
                                cur = item;
                                break;
                            }
                            out.push(']');
                            stack.pop();
                        }
                        Some(Frame::Map(iter, first)) => {
                            if let Some((k, v)) = iter.next() {
                                if !std::mem::replace(first, false) {
                                    out.push(',');
                                }
                                write_json_string(k, out);
                                out.push(':');
                                cur = v;
                                break;
                            }
                            out.push('}');
                            stack.pop();
                        }
                    }
                }
            }
        }

        #[inline]
        pub const fn type_name(&self) -> &'static str {
            match self {
                Self::Null => "null",
                Self::Bool(_) => "bool",
                Self::Int(_) => "int",
                Self::Float(_) => "float",
                Self::String(_) => "string",
                Self::List(_) => "list",
                Self::Map(_) => "map",
            }
        }

        /// Non-recursive deep allocation weight with early exit once `total > limit`.
        pub fn alloc_weight_bounded(&self, limit: usize) -> Result<usize, usize> {
            let add = |total: &mut usize, n: usize| -> Result<(), usize> {
                *total = total.saturating_add(n);
                if *total > limit { Err(*total) } else { Ok(()) }
            };
            match self {
                Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => {
                    let mut t = 0;
                    add(&mut t, 1)?;
                    return Ok(t);
                }
                Self::String(s) => {
                    let mut t = 0;
                    add(&mut t, s.len().max(1))?;
                    return Ok(t);
                }
                Self::List(_) | Self::Map(_) => {}
            }

            let mut total = 0usize;
            let mut stack = vec![self];
            while let Some(node) = stack.pop() {
                match node {
                    Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => {
                        add(&mut total, 1)?
                    }
                    Self::String(s) => add(&mut total, s.len().max(1))?,
                    Self::List(items) => {
                        add(&mut total, 1)?;
                        stack.extend(items);
                    }
                    Self::Map(entries) => {
                        add(&mut total, 1)?;
                        for (k, v) in entries {
                            add(&mut total, k.len().max(1))?;
                            stack.push(v);
                        }
                    }
                }
            }
            Ok(total)
        }

        #[inline]
        pub fn alloc_weight_capped(&self, cap: usize) -> usize {
            self.alloc_weight_bounded(cap).unwrap_or_else(|over| over)
        }

        pub fn alloc_weight(&self) -> usize {
            self.alloc_weight_capped(usize::MAX)
        }
    }

    fn write_json_scalar(val: &TemplateValue, out: &mut String) {
        match val {
            TemplateValue::Null => out.push_str("null"),
            TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            TemplateValue::Int(n) => {
                let _ = write!(out, "{n}");
            }
            TemplateValue::Float(f) if f.is_finite() => {
                let _ = write!(out, "{f}");
            }
            TemplateValue::Float(_) => out.push_str("null"),
            TemplateValue::String(s) => write_json_string(s, out),
            TemplateValue::List(_) | TemplateValue::Map(_) => {}
        }
    }

    fn write_json_string(s: &str, out: &mut String) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    impl fmt::Display for TemplateValue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.to_display_string())
        }
    }

    macro_rules! impl_from_tv {
        ($($ty:ty => |$v:ident| $body:expr),* $(,)?) => {
            $(impl From<$ty> for TemplateValue {
                fn from($v: $ty) -> Self { $body }
            })*
        };
    }

    impl_from_tv!(
        bool => |v| Self::Bool(v),
        i64 => |v| Self::Int(v),
        i32 => |v| Self::Int(i64::from(v)),
        f64 => |v| Self::Float(v),
        String => |v| Self::String(v),
        &str => |v| Self::String(v.to_owned()),
        Vec<TemplateValue> => |v| Self::List(v),
        HashMap<String, TemplateValue> => |v| Self::Map(v),
    );
}
