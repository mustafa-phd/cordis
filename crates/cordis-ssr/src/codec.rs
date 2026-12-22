//! Bounded `postcard` codec, WASM fragment envelopes, and Vite-compatible asset manifest.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde::{Deserialize, Serialize};

use crate::escape::{escape_template, sanitize_html_fragment, sanitize_url_attr};
use crate::html::{
    Html, SsrError, fragment, h, modulepreload, raw, script_module, style, stylesheet, text,
};

/// Default maximum container/enum nesting depth permitted when decoding `postcard` payloads.
pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;
/// Default maximum decoded byte length permitted for base64/postcard island props payloads (1 MiB).
pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;
/// Default maximum byte length permitted for WASM fragment request and response envelopes (4 MiB).
pub const DEFAULT_MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum byte length permitted for JSON and `postcard` asset manifests (16 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Decodes a `postcard` payload enforcing `max_bytes`, [`DEFAULT_MAX_POSTCARD_DEPTH`],
/// and rejecting any trailing bytes with [`SsrError::Codec`].
pub(crate) fn from_postcard_bounded<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, SsrError> {
    if bytes.len() > max_bytes {
        return Err(SsrError::Codec(format!(
            "postcard payload length ({} bytes) exceeds limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let state = DepthState {
        depth: Cell::new(0),
        max: DEFAULT_MAX_POSTCARD_DEPTH,
        exceeded: Cell::new(false),
    };
    let value = T::deserialize(DepthDe(&mut inner, &state)).map_err(|err| {
        if state.exceeded.get() {
            SsrError::Codec(format!(
                "postcard nesting depth exceeded limit ({})",
                state.max
            ))
        } else {
            SsrError::from(err)
        }
    })?;
    let remaining = inner.finalize().map_err(SsrError::from)?;
    if !remaining.is_empty() {
        return Err(SsrError::Codec(format!(
            "unexpected {} trailing byte(s) in postcard payload",
            remaining.len()
        )));
    }
    Ok(value)
}

struct DepthState {
    depth: Cell<usize>,
    max: usize,
    exceeded: Cell<bool>,
}

impl DepthState {
    fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
        let cur = self.depth.get();
        if cur >= self.max {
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

struct DepthDe<'a, D>(D, &'a DepthState);
struct DepthVisitor<'a, V>(V, &'a DepthState);
struct DepthAccess<'a, A>(A, &'a DepthState);
struct DepthSeed<'a, T>(T, &'a DepthState);

macro_rules! fwd_de_leaf {
    ($($method:ident),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
            self.0.$method(v)
        }
    )*};
}

macro_rules! fwd_de_depth {
    ($($method:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* v: V) -> Result<V::Value, Self::Error> {
            let _g = self.1.enter::<Self::Error>()?;
            self.0.$method($($arg,)* DepthVisitor(v, self.1))
        }
    )*};
}

impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthDe<'a, D> {
    type Error = D::Error;
    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
    fwd_de_leaf!(
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_unit,
        deserialize_identifier,
    );
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_unit_struct(name, v)
    }
    fwd_de_depth!(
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
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method<E: de::Error>(self, v: $ty) -> Result<Self::Value, E> {
            self.0.$method(v)
        }
    )*};
}

impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthVisitor<'a, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }
    fwd_visit!(
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
        visit_char(char),
        visit_str(&str),
        visit_borrowed_str(&'de str),
        visit_string(String),
        visit_bytes(&[u8]),
        visit_borrowed_bytes(&'de [u8]),
        visit_byte_buf(Vec<u8>),
    );
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_none()
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_unit()
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.visit_some(DepthDe(d, self.1))
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.visit_newtype_struct(DepthDe(d, self.1))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(DepthAccess(a, self.1))
    }
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(DepthAccess(a, self.1))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0.visit_enum(DepthAccess(a, self.1))
    }
}

impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthAccess<'a, A> {
    type Error = A::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.0.next_element_seed(DepthSeed(seed, self.1))
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthAccess<'a, A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        self.0.next_key_seed(DepthSeed(seed, self.1))
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.next_value_seed(DepthSeed(seed, self.1))
    }
    fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(
        &mut self,
        k: K,
        v: V,
    ) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
        self.0
            .next_entry_seed(DepthSeed(k, self.1), DepthSeed(v, self.1))
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthAccess<'a, A> {
    type Error = A::Error;
    type Variant = DepthAccess<'a, A::Variant>;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (val, inner) = self.0.variant_seed(DepthSeed(seed, self.1))?;
        Ok((val, DepthAccess(inner, self.1)))
    }
}

impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthAccess<'a, A> {
    type Error = A::Error;
    fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.unit_variant()
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.newtype_variant_seed(DepthSeed(seed, self.1))
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Self::Error> {
        self.0.tuple_variant(len, DepthVisitor(v, self.1))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.struct_variant(fields, DepthVisitor(v, self.1))
    }
}

impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthSeed<'a, T> {
    type Value = T::Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(DepthDe(d, self.1))
    }
}

/// Host-to-WASM-guest request to render a deferred SSR fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentRequest {
    pub slot_id: u64,
    pub plugin: String,
    pub fragment: String,
    pub path: String,
    pub props: Vec<u8>,
}

/// Escaped head element contributed by a WASM plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
    Meta { name: String, content: String },
    Link { rel: String, href: String },
    Style(String),
}

impl HeadElement {
    /// Converts this head element into an escaped [`Html`] node.
    #[inline]
    pub fn into_html(self) -> Html {
        match self {
            Self::Meta { name, content } => h("meta").attr("name", name).attr("content", content),
            Self::Link { rel, href } => {
                let safe = match sanitize_url_attr(&href) {
                    Cow::Borrowed(s) if s == href => href,
                    sanitized => sanitized.into_owned(),
                };
                h("link").attr("rel", rel).attr("href", safe)
            }
            Self::Style(css) => style(css),
        }
    }
}

/// Payload returned by a WASM plugin for a deferred fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
    Text(String),
    Markup(String),
    Error(String),
}

/// WASM-guest-to-host response for a deferred SSR fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentResponse {
    pub slot_id: u64,
    pub head: Vec<HeadElement>,
    pub body: FragmentBody,
}

impl FragmentResponse {
    fn convert(self, escape_tmpl: bool) -> Result<Html, SsrError> {
        let body = match self.body {
            FragmentBody::Text(s) => text(s),
            FragmentBody::Markup(m) => {
                let sanitized = sanitize_html_fragment(&m);
                if escape_tmpl {
                    match escape_template(&sanitized) {
                        Cow::Borrowed(_) => raw(sanitized),
                        Cow::Owned(escaped) => raw(escaped),
                    }
                } else {
                    raw(sanitized)
                }
            }
            FragmentBody::Error(msg) => return Err(SsrError::Deferred(msg)),
        };
        if self.head.is_empty() {
            Ok(body)
        } else {
            let head_nodes = self.head.into_iter().map(HeadElement::into_html).collect();
            Ok(fragment([Html::Head(head_nodes), body]))
        }
    }

    /// Converts the response into an [`Html`] node or [`SsrError::Deferred`],
    /// sanitizing [`FragmentBody::Markup`] and escaping any `</template` sequences.
    #[inline]
    pub fn into_html(self) -> Result<Html, SsrError> {
        self.convert(true)
    }

    /// Converts the response for deferred `Suspense` streaming, sanitizing
    /// [`FragmentBody::Markup`] (stream emission escapes `</template` in one pass).
    #[inline]
    pub fn into_deferred_html(self) -> Result<Html, SsrError> {
        self.convert(false)
    }
}

/// Serializes a [`FragmentRequest`] into binary `postcard` bytes.
#[inline]
pub fn encode_fragment_request(req: &FragmentRequest) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(req).map_err(SsrError::from)
}

/// Deserializes a [`FragmentRequest`] from binary `postcard` bytes.
#[inline]
pub fn decode_fragment_request(bytes: &[u8]) -> Result<FragmentRequest, SsrError> {
    from_postcard_bounded(bytes, DEFAULT_MAX_FRAGMENT_BYTES)
}

/// Serializes a [`FragmentResponse`] into binary `postcard` bytes.
#[inline]
pub fn encode_fragment_response(res: &FragmentResponse) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(res).map_err(SsrError::from)
}

/// Deserializes a [`FragmentResponse`] from binary `postcard` bytes.
#[inline]
pub fn decode_fragment_response(bytes: &[u8]) -> Result<FragmentResponse, SsrError> {
    from_postcard_bounded(bytes, DEFAULT_MAX_FRAGMENT_BYTES)
}

/// Single asset entry in a Vite-compatible manifest (`.vite/manifest.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    pub file: String,
    #[serde(default)]
    pub src: Option<String>,
    #[serde(default, rename = "isEntry")]
    pub is_entry: bool,
    #[serde(default, rename = "isDynamicEntry")]
    pub is_dynamic_entry: bool,
    #[serde(default)]
    pub css: Vec<String>,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default, rename = "dynamicImports")]
    pub dynamic_imports: Vec<String>,
    #[serde(default)]
    pub assets: Vec<String>,
}

/// O(1) hash-indexed Vite asset manifest for resolving hashed scripts,
/// stylesheets, and transitive `modulepreload` links during SSR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetManifest {
    entries: HashMap<String, AssetEntry>,
    base: String,
}

impl Default for AssetManifest {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

fn parse_manifest_json(bytes: &[u8]) -> Result<HashMap<String, AssetEntry>, SsrError> {
    if bytes.len() > DEFAULT_MAX_MANIFEST_BYTES {
        return Err(SsrError::Codec(format!(
            "manifest JSON length ({} bytes) exceeds limit ({DEFAULT_MAX_MANIFEST_BYTES} bytes)",
            bytes.len()
        )));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        sonic_rs::from_slice(bytes).map_err(|err| SsrError::Codec(err.to_string()))
    }
    #[cfg(target_arch = "wasm32")]
    {
        serde_json::from_slice(bytes).map_err(|err| SsrError::Codec(err.to_string()))
    }
}

#[inline]
fn has_url_scheme(s: &str) -> bool {
    let trimmed = s.trim_start_matches(|c: char| (c as u32) <= 0x20);
    for &b in trimmed.as_bytes() {
        match b {
            b'/' | b'?' | b'#' => return false,
            b':' => return true,
            _ => {}
        }
    }
    false
}

impl AssetManifest {
    /// Creates an empty [`AssetManifest`] with the default `"/"` base URL prefix.
    #[inline]
    pub fn new() -> Self {
        Self::from_entries(HashMap::new())
    }

    /// Creates an [`AssetManifest`] from pre-built entries with the default `"/"` base prefix.
    #[inline]
    pub fn from_entries(entries: HashMap<String, AssetEntry>) -> Self {
        Self {
            entries,
            base: "/".to_owned(),
        }
    }

    /// Sets the base URL prefix used when resolving asset paths.
    #[inline]
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base = base.into();
        self
    }

    /// Returns the configured base URL prefix.
    #[inline]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Parses a Vite manifest JSON string (`sonic-rs` on native, `serde_json` on `wasm32`).
    #[inline]
    pub fn from_json_str(json: &str) -> Result<Self, SsrError> {
        Self::from_json_bytes(json.as_bytes())
    }

    /// Parses a Vite manifest JSON byte slice (`sonic-rs` on native, `serde_json` on `wasm32`).
    #[inline]
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, SsrError> {
        Ok(Self::from_entries(parse_manifest_json(bytes)?))
    }

    /// Encodes this manifest into binary `postcard` bytes.
    #[inline]
    pub fn to_postcard(&self) -> Result<Vec<u8>, SsrError> {
        postcard::to_allocvec(self).map_err(SsrError::from)
    }

    /// Decodes an [`AssetManifest`] from binary `postcard` bytes.
    #[inline]
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, SsrError> {
        from_postcard_bounded(bytes, DEFAULT_MAX_MANIFEST_BYTES)
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&AssetEntry> {
        self.entries.get(key)
    }
    #[inline]
    pub fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[inline]
    pub fn entries(&self) -> &HashMap<String, AssetEntry> {
        &self.entries
    }

    /// Normalizes an asset `path` against `self.base`, collapsing duplicate slashes.
    pub fn resolve_url(&self, path: &str) -> String {
        if has_url_scheme(path) {
            return path.to_owned();
        }
        let rel = path.trim_start_matches('/');
        let prefix = if self.base.is_empty() {
            if path.starts_with('/') { "/" } else { "" }
        } else {
            let t = self.base.trim_end_matches('/');
            if t.is_empty() { "/" } else { t }
        };
        if prefix.is_empty() {
            return rel.to_owned();
        }
        let need_slash = prefix != "/";
        let mut out = String::with_capacity(prefix.len() + usize::from(need_slash) + rel.len());
        out.push_str(prefix);
        if need_slash {
            out.push('/');
        }
        out.push_str(rel);
        out
    }

    /// Resolves a single logical entry key into deduplicated asset tags, or `None` if missing.
    pub fn entry_tags(&self, entry_key: &str) -> Option<Vec<Html>> {
        self.entries
            .contains_key(entry_key)
            .then(|| self.resolve_entries([entry_key]))
    }

    /// Resolves a single logical entry key into deduplicated asset tags (empty if missing).
    #[inline]
    pub fn head_tags(&self, entry_key: &str) -> Vec<Html> {
        self.entry_tags(entry_key).unwrap_or_default()
    }

    /// Resolves multiple logical entry keys with cycle-safe transitive `imports` and `css` traversal.
    pub fn resolve_entries<'a>(&self, entry_keys: impl IntoIterator<Item = &'a str>) -> Vec<Html> {
        let (mut visited, mut seen_css, mut seen_preloads, mut seen_scripts) = (
            HashSet::new(),
            HashSet::new(),
            HashSet::new(),
            HashSet::new(),
        );
        let (mut css_files, mut preload_files, mut script_files, mut stack) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());

        for key in entry_keys {
            let Some((stored_key, entry)) = self.entries.get_key_value(key) else {
                continue;
            };
            if !entry.file.is_empty() && seen_scripts.insert(entry.file.as_str()) {
                script_files.push(entry.file.as_str());
            }
            if visited.insert(stored_key.as_str()) {
                stack.push((stored_key.as_str(), true));
                while let Some((chunk_key, is_root)) = stack.pop() {
                    let Some(chunk) = self.entries.get(chunk_key) else {
                        continue;
                    };
                    for css in &chunk.css {
                        if !css.is_empty() && seen_css.insert(css.as_str()) {
                            css_files.push(css.as_str());
                        }
                    }
                    if !is_root
                        && !chunk.file.is_empty()
                        && seen_preloads.insert(chunk.file.as_str())
                    {
                        preload_files.push(chunk.file.as_str());
                    }
                    for import_key in chunk.imports.iter().rev() {
                        if let Some((imp_k, _)) = self.entries.get_key_value(import_key.as_str())
                            && visited.insert(imp_k.as_str())
                        {
                            stack.push((imp_k.as_str(), false));
                        }
                    }
                }
            }
        }

        let mut tags =
            Vec::with_capacity(css_files.len() + preload_files.len() + script_files.len());
        tags.extend(
            css_files
                .into_iter()
                .map(|c| stylesheet(self.resolve_url(c))),
        );
        tags.extend(
            preload_files
                .into_iter()
                .map(|p| modulepreload(self.resolve_url(p))),
        );
        tags.extend(
            script_files
                .into_iter()
                .map(|s| script_module(self.resolve_url(s))),
        );
        tags
    }
}
