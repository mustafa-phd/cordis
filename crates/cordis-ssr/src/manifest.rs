//! Vite-compatible SSR asset manifest loader with O(1) entry lookup, cycle-safe
//! transitive dependency resolution, and binary `postcard` transport.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_MANIFEST_BYTES, from_postcard_bounded};
use crate::html::{Html, SsrError, modulepreload, script_module, stylesheet};

/// Single asset entry in a Vite-compatible manifest (`.vite/manifest.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    /// Hashed output file path relative to the build output directory.
    pub file: String,
    /// Original source file path, if present.
    #[serde(default)]
    pub src: Option<String>,
    /// Whether this chunk is a build entry point.
    #[serde(default, rename = "isEntry")]
    pub is_entry: bool,
    /// Whether this chunk is a dynamic import entry point.
    #[serde(default, rename = "isDynamicEntry")]
    pub is_dynamic_entry: bool,
    /// Stylesheets directly imported by this chunk.
    #[serde(default)]
    pub css: Vec<String>,
    /// Manifest keys of statically imported chunks.
    #[serde(default)]
    pub imports: Vec<String>,
    /// Manifest keys of dynamically imported chunks.
    #[serde(default, rename = "dynamicImports")]
    pub dynamic_imports: Vec<String>,
    /// Static asset paths referenced by this chunk.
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

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn parse_manifest_json_str(json: &str) -> Result<HashMap<String, AssetEntry>, SsrError> {
    sonic_rs::from_str(json).map_err(|err| SsrError::Codec(err.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[inline]
fn parse_manifest_json_str(json: &str) -> Result<HashMap<String, AssetEntry>, SsrError> {
    serde_json::from_str(json).map_err(|err| SsrError::Codec(err.to_string()))
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn parse_manifest_json_bytes(bytes: &[u8]) -> Result<HashMap<String, AssetEntry>, SsrError> {
    sonic_rs::from_slice(bytes).map_err(|err| SsrError::Codec(err.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[inline]
fn parse_manifest_json_bytes(bytes: &[u8]) -> Result<HashMap<String, AssetEntry>, SsrError> {
    serde_json::from_slice(bytes).map_err(|err| SsrError::Codec(err.to_string()))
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
        Self {
            entries: HashMap::new(),
            base: "/".to_owned(),
        }
    }

    /// Creates an [`AssetManifest`] from pre-built manifest entries with the
    /// default `"/"` base URL prefix.
    #[inline]
    pub fn from_entries(entries: HashMap<String, AssetEntry>) -> Self {
        Self {
            entries,
            base: "/".to_owned(),
        }
    }

    /// Sets the base URL prefix (e.g. `"/"`, `"/static/"`, `"https://cdn.example.com/"`)
    /// used when resolving asset paths.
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
    ///
    /// Returns [`SsrError::Codec`] if the input exceeds [`DEFAULT_MAX_MANIFEST_BYTES`]
    /// or the JSON is malformed.
    #[inline]
    pub fn from_json_str(json: &str) -> Result<Self, SsrError> {
        if json.len() > DEFAULT_MAX_MANIFEST_BYTES {
            return Err(SsrError::Codec(format!(
                "manifest JSON length ({} bytes) exceeds limit ({DEFAULT_MAX_MANIFEST_BYTES} bytes)",
                json.len()
            )));
        }
        let entries = parse_manifest_json_str(json)?;
        Ok(Self::from_entries(entries))
    }

    /// Parses a Vite manifest JSON byte slice (`sonic-rs` on native, `serde_json` on `wasm32`).
    ///
    /// Returns [`SsrError::Codec`] if the input exceeds [`DEFAULT_MAX_MANIFEST_BYTES`]
    /// or the JSON is malformed.
    #[inline]
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, SsrError> {
        if bytes.len() > DEFAULT_MAX_MANIFEST_BYTES {
            return Err(SsrError::Codec(format!(
                "manifest JSON length ({} bytes) exceeds limit ({DEFAULT_MAX_MANIFEST_BYTES} bytes)",
                bytes.len()
            )));
        }
        let entries = parse_manifest_json_bytes(bytes)?;
        Ok(Self::from_entries(entries))
    }

    /// Encodes this manifest into binary `postcard` bytes for internal or WASM transport.
    #[inline]
    pub fn to_postcard(&self) -> Result<Vec<u8>, SsrError> {
        postcard::to_allocvec(self).map_err(SsrError::from)
    }

    /// Decodes an [`AssetManifest`] from binary `postcard` bytes.
    ///
    /// Returns [`SsrError::Codec`] if the payload exceeds [`DEFAULT_MAX_MANIFEST_BYTES`],
    /// exceeds the nesting depth limit, contains trailing bytes, or is malformed.
    #[inline]
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, SsrError> {
        from_postcard_bounded(bytes, DEFAULT_MAX_MANIFEST_BYTES)
    }

    /// Looks up a manifest entry by logical entry key in O(1) time.
    #[inline]
    pub fn get(&self, key: &str) -> Option<&AssetEntry> {
        self.entries.get(key)
    }

    /// Returns `true` if `key` exists in the manifest.
    #[inline]
    pub fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    /// Returns the number of entries in the manifest.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the manifest contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a reference to the underlying O(1) entry map.
    #[inline]
    pub fn entries(&self) -> &HashMap<String, AssetEntry> {
        &self.entries
    }

    /// Normalizes an asset `path` against `self.base`, collapsing duplicate
    /// slashes between the base prefix and leading slashes on `path`.
    ///
    /// Paths containing an explicit URI scheme (such as `https:` or disallowed
    /// schemes like `javascript:`) are returned verbatim so downstream
    /// [`crate::sanitize_url_attr`] enforces scheme allowlisting.
    pub fn resolve_url(&self, path: &str) -> String {
        if has_url_scheme(path) {
            return path.to_owned();
        }
        let rel = path.trim_start_matches('/');
        if self.base.is_empty() {
            if path.starts_with('/') {
                let mut out = String::with_capacity(rel.len() + 1);
                out.push('/');
                out.push_str(rel);
                return out;
            }
            return rel.to_owned();
        }
        let base_trimmed = self.base.trim_end_matches('/');
        if base_trimmed.is_empty() {
            let mut out = String::with_capacity(rel.len() + 1);
            out.push('/');
            out.push_str(rel);
            out
        } else {
            let mut out = String::with_capacity(base_trimmed.len() + 1 + rel.len());
            out.push_str(base_trimmed);
            out.push('/');
            out.push_str(rel);
            out
        }
    }

    /// Resolves a single logical entry key into deduplicated `<link rel="stylesheet">`,
    /// `<link rel="modulepreload">`, and `<script type="module">` tags, returning
    /// `None` if `entry_key` is not present in the manifest.
    pub fn entry_tags(&self, entry_key: &str) -> Option<Vec<Html>> {
        if !self.entries.contains_key(entry_key) {
            return None;
        }
        Some(self.resolve_entries([entry_key]))
    }

    /// Resolves a single logical entry key into deduplicated `<link rel="stylesheet">`,
    /// `<link rel="modulepreload">`, and `<script type="module">` tags, returning
    /// an empty `Vec` if `entry_key` is missing.
    #[inline]
    pub fn head_tags(&self, entry_key: &str) -> Vec<Html> {
        self.entry_tags(entry_key).unwrap_or_default()
    }

    /// Resolves multiple logical entry keys together with cycle-safe transitive
    /// `imports` and `css` traversal, emitting deduplicated `<link rel="stylesheet">`,
    /// `<link rel="modulepreload">`, and `<script type="module">` tags.
    ///
    /// Missing entry keys and missing imported chunk keys are skipped gracefully.
    pub fn resolve_entries<'a>(&self, entry_keys: impl IntoIterator<Item = &'a str>) -> Vec<Html> {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut seen_css: HashSet<&str> = HashSet::new();
        let mut seen_preloads: HashSet<&str> = HashSet::new();
        let mut seen_scripts: HashSet<&str> = HashSet::new();

        let mut css_files: Vec<&str> = Vec::new();
        let mut preload_files: Vec<&str> = Vec::new();
        let mut script_files: Vec<&str> = Vec::new();
        let mut stack: Vec<(&str, bool)> = Vec::new();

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
        for css in css_files {
            tags.push(stylesheet(self.resolve_url(css)));
        }
        for preload_file in preload_files {
            tags.push(modulepreload(self.resolve_url(preload_file)));
        }
        for script_file in script_files {
            tags.push(script_module(self.resolve_url(script_file)));
        }
        tags
    }
}
