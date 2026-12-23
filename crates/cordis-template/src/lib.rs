//! Astro-style template manager plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

pub mod ir;
pub mod render;
pub mod runtime;
pub mod vm;
pub use ir::parser;

pub use codec::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_bounded,
    from_postcard_with_limits,
};
pub use cordis_ssr::{
    ClientDirective, VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template,
    escape_text, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
    sanitize_html_fragment, sanitize_srcset_attr, sanitize_url_attr,
};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, ConditionalBranch, DEFAULT_SLOT, IrOp,
    PropArg, PropBinding, PropSchema, TEMPLATE_HASH_DOMAIN, TemplateCompiler, attr_sanitizer,
    compute_template_hash,
};
pub use parser::{
    DEFAULT_MAX_HTML_DEPTH, DEFAULT_MAX_PARSE_DEPTH, FrontmatterSplit, derive_scope_attr,
    is_component_tag, parse_template_body, parse_template_body_with_limit, scope_css,
    split_frontmatter, valid_name, valid_tag_name,
};
pub use render::{
    AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream,
    render_to_ssr_html, render_to_string, render_to_string_async,
    render_via_ssr_document_stream_async,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use render::{
    TemplateStreamRouteBuilder, mount_template_route, mount_template_stream_route,
    mount_template_stream_route_with_context, mount_template_stream_route_with_head,
};
pub use runtime::{
    CacheUpdateOutcome, SignedTemplateBundle, TEMPLATE_BUNDLE_CONTEXT, TEMPLATE_BUNDLE_VERSION,
    TEMPLATE_SERVICE_NAME, TemplateCache, TemplateConfig, TemplateId, TemplateInterceptMeta,
    TemplateRequest, TemplateResponse, TemplateService, TemplateTrustStore, template_component,
    template_component_with_config,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{
    DEFAULT_TEMPLATE_DEBOUNCE_MS, DEFAULT_TEMPLATE_MAX_PENDING, InvalidationListener,
    TemplateWatchInvalidation, TemplateWatcher, is_template_path,
};
pub use value::TemplateValue;
pub use vm::{
    CompiledScript, HostFn, HostRegistry, TemplateImport, VmBudget, VmLimits, compile_expression,
    compile_frontmatter, eval_expression, hash_frontmatter, normalize_frontmatter,
};

pub mod error {
    use cordis_core::integrity::IntegrityError;
    use serde::{Deserialize, Serialize};
    use std::fmt;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct SourceSpan {
        pub line: usize,
        pub column: usize,
        pub offset: usize,
    }
    impl SourceSpan {
        pub const fn new(line: usize, column: usize, offset: usize) -> Self {
            Self {
                line,
                column,
                offset,
            }
        }
        pub fn from_offset(src: &str, off: usize) -> Self {
            let off = off.min(src.len());
            let (mut line, mut column) = (1, 1);
            for &b in &src.as_bytes()[..off] {
                if b == b'\n' {
                    (line, column) = (line + 1, 1);
                } else {
                    column += 1;
                }
            }
            Self {
                line,
                column,
                offset: off,
            }
        }
    }
    impl fmt::Display for SourceSpan {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}:{}", self.line, self.column)
        }
    }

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
                Self::FuelExhausted { limit: l } => {
                    write!(f, "instruction fuel exhausted (limit: {l})")
                }
                Self::DepthExceeded { limit: l } => {
                    write!(f, "maximum nesting depth exceeded (limit: {l})")
                }
                Self::LoopLimitExceeded { limit: l } => {
                    write!(f, "maximum loop iterations exceeded (limit: {l})")
                }
                Self::AllocationLimitExceeded { limit: l } => {
                    write!(f, "maximum allocation budget exceeded (limit: {l})")
                }
                Self::UnknownHostFunction(n) => write!(f, "host function `{n}` is not allowlisted"),
                Self::HostCallFailed(m) => write!(f, "host call failed: {m}"),
                Self::TypeMismatch(m) => write!(f, "type mismatch: {m}"),
                Self::DivisionByZero => f.write_str("division or modulo by zero"),
                Self::ConstReassignment(n) => {
                    write!(f, "cannot reassign immutable const binding `{n}`")
                }
                Self::UndefinedVariable(n) => write!(f, "undefined variable `{n}`"),
                Self::InvalidBytecode(m) => write!(f, "invalid bytecode: {m}"),
            }
        }
    }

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
        pub fn parse(m: impl Into<String>, span: SourceSpan) -> Self {
            Self::Parse {
                message: m.into(),
                span,
            }
        }
        pub fn compile(m: impl Into<String>, span: SourceSpan) -> Self {
            Self::Compile {
                message: m.into(),
                span,
            }
        }
        pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
            Self::Vm { kind, span }
        }
        pub const fn span(&self) -> Option<SourceSpan> {
            match self {
                Self::Parse { span, .. } | Self::Compile { span, .. } | Self::Vm { span, .. } => {
                    Some(*span)
                }
                _ => None,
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
                Self::Render(m) => write!(f, "template render error: {m}"),
                Self::Cache(m) => write!(f, "template cache error: {m}"),
                Self::Integrity(e) => write!(f, "template integrity error: {e}"),
                Self::Codec(m) => write!(f, "template codec error: {m}"),
            }
        }
    }
    impl std::error::Error for TemplateError {}
    impl From<IntegrityError> for TemplateError {
        fn from(e: IntegrityError) -> Self {
            Self::Integrity(e)
        }
    }
    impl From<postcard::Error> for TemplateError {
        fn from(e: postcard::Error) -> Self {
            Self::Codec(e.to_string())
        }
    }
}

pub mod codec {
    use crate::error::TemplateError;
    use serde::de::{
        self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
        VariantAccess, Visitor,
    };
    use std::{cell::Cell, fmt};

    pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
    pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;

    pub fn from_postcard_bounded<T: DeserializeOwned>(b: &[u8]) -> Result<T, TemplateError> {
        from_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
    }
    pub fn from_postcard_with_limits<T: DeserializeOwned>(
        b: &[u8],
        max_b: usize,
        max_d: usize,
    ) -> Result<T, TemplateError> {
        if b.len() > max_b {
            return Err(TemplateError::Codec(format!(
                "postcard payload {} exceeds {max_b} bytes",
                b.len()
            )));
        }
        let (mut inner, st) = (
            postcard::Deserializer::from_bytes(b),
            State(Cell::new(0), max_d, Cell::new(false)),
        );
        let val = T::deserialize(Wrap(&mut inner, &st)).map_err(|e| {
            if st.2.get() {
                TemplateError::Codec(format!("postcard nesting depth exceeded ({max_d})"))
            } else {
                e.into()
            }
        })?;
        let rem = inner.finalize()?;
        if !rem.is_empty() {
            return Err(TemplateError::Codec(format!(
                "unexpected {} trailing byte(s) in postcard",
                rem.len()
            )));
        }
        Ok(val)
    }

    struct State(Cell<usize>, usize, Cell<bool>);
    struct Guard<'a>(&'a State);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.0.set(self.0.0.get().saturating_sub(1));
        }
    }
    impl State {
        fn enter<E: de::Error>(&self) -> Result<Guard<'_>, E> {
            let cur = self.0.get();
            if cur >= self.1 {
                self.2.set(true);
                return Err(de::Error::custom("postcard nesting depth exceeded"));
            }
            self.0.set(cur + 1);
            Ok(Guard(self))
        }
    }
    struct Wrap<'a, T>(T, &'a State);
    macro_rules! impl_wrap {
        (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
            impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for Wrap<'a, D> {
                type Error = D::Error;
                fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
                $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
                $(fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* Wrap(v, self.1)) })*
            }
            impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for Wrap<'a, V> {
                type Value = V::Value;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
                $(fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
                $(fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(Wrap(x, self.1)) })*
            }
            impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for Wrap<'a, A> {
                type Error = A::Error;
                fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(Wrap(s, self.1)) }
                fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
            }
            impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for Wrap<'a, A> {
                type Error = A::Error;
                fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(Wrap(s, self.1)) }
                fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(Wrap(s, self.1)) }
                fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> { self.0.next_entry_seed(Wrap(k, self.1), Wrap(v, self.1)) }
                fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
            }
            impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for Wrap<'a, A> {
                type Error = A::Error;
                type Variant = Wrap<'a, A::Variant>;
                fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> { let (v, r) = self.0.variant_seed(Wrap(s, self.1))?; Ok((v, Wrap(r, self.1))) }
            }
            impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for Wrap<'a, A> {
                type Error = A::Error;
                fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
                fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(Wrap(s, self.1)) }
                fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, Wrap(v, self.1)) }
                fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, Wrap(v, self.1)) }
            }
            impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for Wrap<'a, T> {
                type Value = T::Value;
                fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(Wrap(d, self.1)) }
            }
        };
    }
    impl_wrap!(
        dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(), deserialize_unit_struct(n: &'static str), deserialize_identifier();
        dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize), deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
        vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32), visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String), visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
        vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
    );
}

pub mod value {
    use crate::{codec::from_postcard_bounded, error::TemplateError};
    use cordis_core::codec::encode_postcard;
    use serde::{Deserialize, Serialize};
    use serde_json::ser::{CompactFormatter, Formatter as _};
    use std::{collections::HashMap, fmt};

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
            Ok(encode_postcard(self)?)
        }
        pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
            from_postcard_bounded(b)
        }
        pub fn from_postcard_map(b: &[u8]) -> Result<HashMap<String, Self>, TemplateError> {
            from_postcard_bounded(b)
        }
        pub fn is_truthy(&self) -> bool {
            match self {
                Self::Null => false,
                Self::Bool(b) => *b,
                Self::Int(n) => *n != 0,
                Self::Float(f) => *f != 0.0 && !f.is_nan(),
                Self::String(s) => !s.is_empty(),
                Self::List(v) => !v.is_empty(),
                Self::Map(m) => !m.is_empty(),
            }
        }
        pub fn to_display_string(&self) -> String {
            match self {
                Self::Null => String::new(),
                Self::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
                Self::Int(n) => n.to_string(),
                Self::Float(f) => f.to_string(),
                Self::String(s) => s.clone(),
                _ => self.to_json_string(),
            }
        }
        /// Serializes this value to a compact JSON string iteratively.
        ///
        /// Non-finite floats (`NaN`, `Infinity`, `-Infinity`) serialize as `null`.
        /// `TemplateValue::Map` entries are emitted in `HashMap` iteration order.
        pub fn to_json_string(&self) -> String {
            let mut s = String::new();
            self.write_json(&mut s);
            s
        }
        pub fn alloc_weight_capped(&self, cap: usize) -> usize {
            self.alloc_weight_bounded(cap).unwrap_or_else(|o| o)
        }
        pub fn alloc_weight(&self) -> usize {
            self.alloc_weight_capped(usize::MAX)
        }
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
        /// Appends a compact JSON representation of this value to `out` iteratively.
        ///
        /// Uses an explicit heap stack backed by `serde_json` so deeply nested trees remain
        /// stack-safe. Non-finite floats (`NaN`, `Infinity`, `-Infinity`) serialize as `null`.
        /// `TemplateValue::Map` entries are emitted in `HashMap` iteration order.
        pub fn write_json(&self, out: &mut String) {
            write_json_frames(vec![JsonFrame::Val(self)], out);
        }
        pub(crate) fn write_map_json(m: &HashMap<String, Self>, out: &mut String) {
            let mut st = Vec::with_capacity(m.len() * 2 + 2);
            st.push(JsonFrame::ObjEnd);
            let len = m.len();
            for (i, (k, v)) in m.iter().enumerate() {
                st.push(JsonFrame::ObjVal(v));
                st.push(JsonFrame::ObjKey(k, i + 1 == len));
            }
            st.push(JsonFrame::ObjBegin);
            write_json_frames(st, out);
        }
        pub(crate) fn map_alloc_weight_capped(m: &HashMap<String, Self>, limit: usize) -> usize {
            let mut total = 1usize;
            let mut st = Vec::with_capacity(m.len());
            for (k, v) in m {
                total = total.saturating_add(k.len().max(1));
                if total > limit {
                    return total;
                }
                st.push(v);
            }
            alloc_weight_stack(total, st, limit).unwrap_or_else(|o| o)
        }
        pub fn alloc_weight_bounded(&self, limit: usize) -> Result<usize, usize> {
            alloc_weight_stack(0, vec![self], limit)
        }
    }

    enum JsonFrame<'a> {
        Val(&'a TemplateValue),
        ArrVal(&'a TemplateValue, bool),
        ArrEnd,
        ObjBegin,
        ObjKey(&'a str, bool),
        ObjVal(&'a TemplateValue),
        ObjEnd,
    }

    fn write_json_frames(mut st: Vec<JsonFrame<'_>>, out: &mut String) {
        let (mut fmt, mut buf) = (CompactFormatter, Vec::new());
        while let Some(fr) = st.pop() {
            match fr {
                JsonFrame::ArrEnd => {
                    let _ = fmt.end_array(&mut buf);
                }
                JsonFrame::ObjBegin => {
                    let _ = fmt.begin_object(&mut buf);
                }
                JsonFrame::ObjEnd => {
                    let _ = fmt.end_object(&mut buf);
                }
                JsonFrame::ArrVal(v, first) => {
                    let _ = fmt.begin_array_value(&mut buf, first);
                    st.push(JsonFrame::Val(v));
                }
                JsonFrame::ObjKey(k, first) => {
                    let _ = fmt.begin_object_key(&mut buf, first);
                    let _ = serde_json::to_writer(&mut buf, k);
                    let _ = fmt.end_object_key(&mut buf);
                }
                JsonFrame::ObjVal(v) => {
                    let _ = fmt.begin_object_value(&mut buf);
                    st.push(JsonFrame::Val(v));
                }
                JsonFrame::Val(TemplateValue::Null) => {
                    let _ = fmt.write_null(&mut buf);
                }
                JsonFrame::Val(TemplateValue::Bool(b)) => {
                    let _ = fmt.write_bool(&mut buf, *b);
                }
                JsonFrame::Val(TemplateValue::Int(n)) => {
                    let _ = fmt.write_i64(&mut buf, *n);
                }
                JsonFrame::Val(TemplateValue::Float(f)) => {
                    let _ = serde_json::to_writer(&mut buf, f);
                }
                JsonFrame::Val(TemplateValue::String(s)) => {
                    let _ = serde_json::to_writer(&mut buf, s);
                }
                JsonFrame::Val(TemplateValue::List(v)) => {
                    let _ = fmt.begin_array(&mut buf);
                    st.push(JsonFrame::ArrEnd);
                    for (i, x) in v.iter().enumerate().rev() {
                        st.push(JsonFrame::ArrVal(x, i == 0));
                    }
                }
                JsonFrame::Val(TemplateValue::Map(m)) => {
                    let _ = fmt.begin_object(&mut buf);
                    st.push(JsonFrame::ObjEnd);
                    let len = m.len();
                    for (i, (k, v)) in m.iter().enumerate() {
                        st.push(JsonFrame::ObjVal(v));
                        st.push(JsonFrame::ObjKey(k, i + 1 == len));
                    }
                }
            }
        }
        if let Ok(s) = String::from_utf8(buf) {
            out.push_str(&s);
        }
    }
    fn alloc_weight_stack(
        mut total: usize,
        mut st: Vec<&TemplateValue>,
        limit: usize,
    ) -> Result<usize, usize> {
        while let Some(node) = st.pop() {
            let add = match node {
                TemplateValue::Null
                | TemplateValue::Bool(_)
                | TemplateValue::Int(_)
                | TemplateValue::Float(_) => 1,
                TemplateValue::String(s) => s.len().max(1),
                TemplateValue::List(v) => {
                    st.extend(v);
                    1
                }
                TemplateValue::Map(m) => m.iter().fold(1usize, |w, (k, v)| {
                    st.push(v);
                    w.saturating_add(k.len().max(1))
                }),
            };
            total = total.saturating_add(add);
            if total > limit {
                return Err(total);
            }
        }
        Ok(total)
    }

    impl fmt::Display for TemplateValue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.to_display_string())
        }
    }
    macro_rules! impl_from_tv {
        ($($ty:ty => |$v:ident| $body:expr),* $(,)?) => { $(impl From<$ty> for TemplateValue { fn from($v: $ty) -> Self { $body } })* };
    }
    impl_from_tv!(
        bool => |v| Self::Bool(v), i64 => |v| Self::Int(v), i32 => |v| Self::Int(i64::from(v)),
        f64 => |v| Self::Float(v), String => |v| Self::String(v), &str => |v| Self::String(v.to_owned()),
        Vec<TemplateValue> => |v| Self::List(v), HashMap<String, TemplateValue> => |v| Self::Map(v),
    );
}
