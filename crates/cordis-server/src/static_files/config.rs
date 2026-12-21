//! Serializable configuration types for `cordis_server::static_files`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// `Content-Disposition` mode for served static files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    /// Emit `Content-Disposition: attachment; filename*=UTF-8''...`.
    Attachment,
    /// Emit `Content-Disposition: inline`.
    Inline,
}

impl Disposition {
    /// Serializes this disposition to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`Disposition`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Policy for requests targeting hidden files or directories whose path contains a leading-`.` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
    /// Respond with `404 Not Found` without triggering `spa_fallback` (default).
    #[default]
    Ignore,
    /// Respond with `403 Forbidden` without triggering `spa_fallback`.
    Deny,
    /// Serve dotfiles normally unless blocked by `exclude`.
    Allow,
}

impl DotfilesPolicy {
    /// Serializes this dotfiles policy to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`DotfilesPolicy`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Configuration for the static file middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticConfig {
    /// Root directory to serve, resolved against `std:fs` base URL.
    pub root: String,
    /// `Content-Disposition` mode (`attachment` or `inline`); omitted when `None`.
    #[serde(default)]
    pub disposition: Option<Disposition>,
    /// Pass requests for missing files to the next route instead of responding with 404.
    #[serde(default)]
    pub fallthrough: bool,
    /// Glob patterns relative to `root` for files to exclude from serving.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Index filenames tried in order when serving a directory.
    #[serde(default = "default_index")]
    pub index: Vec<String>,
    /// Redirect directory requests without a trailing slash with HTTP 301.
    #[serde(default = "default_true")]
    pub redirect: bool,
    /// Fallback extensions appended in order when a requested file is missing.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Custom error pages relative to `root`, keyed by HTTP status code.
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,
    /// Emit `ETag` headers and evaluate `If-None-Match` and `If-Range` conditional requests.
    #[serde(default = "default_true")]
    pub etag: bool,
    /// Emit strong `"..."` `ETag` values (default `true`); set to `false` for weak `W/"..."` tags.
    #[serde(default = "default_true")]
    pub strong_etag: bool,
    /// Emit `Last-Modified` headers and evaluate `If-Modified-Since` conditional requests.
    #[serde(default = "default_true")]
    pub last_modified: bool,
    /// Emit `Cache-Control` headers using `max_age` and `immutable`.
    #[serde(default = "default_true")]
    pub cache_control: bool,
    /// `max-age` directive for `Cache-Control` in seconds.
    #[serde(default)]
    pub max_age: u64,
    /// Append the `immutable` directive to `Cache-Control`.
    #[serde(default)]
    pub immutable: bool,
    /// Advertise `Accept-Ranges: bytes` and serve single byte-range requests with `206 Partial Content`.
    #[serde(default = "default_true")]
    pub accept_ranges: bool,
    /// Fallback file relative to `root` served with status `200 OK` when a `GET` or `HEAD` request misses a file.
    #[serde(default)]
    pub spa_fallback: Option<String>,
    /// Policy for hidden files and directories whose path contains a leading-`.` segment.
    #[serde(default)]
    pub dotfiles: DotfilesPolicy,
    /// Serve precompressed `.br` and `.gz` sibling files when accepted by the client.
    #[serde(default)]
    pub precompressed: bool,
}

fn default_index() -> Vec<String> {
    vec!["index.html".to_owned(), "index.htm".to_owned()]
}

const fn default_true() -> bool {
    true
}

impl StaticConfig {
    /// Creates a [`StaticConfig`] for `root` with defaults matching `@cordisjs/server-static`.
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            disposition: None,
            fallthrough: false,
            exclude: Vec::new(),
            index: default_index(),
            redirect: true,
            extensions: Vec::new(),
            error_pages: BTreeMap::new(),
            etag: true,
            strong_etag: true,
            last_modified: true,
            cache_control: true,
            max_age: 0,
            immutable: false,
            accept_ranges: true,
            spa_fallback: None,
            dotfiles: DotfilesPolicy::Ignore,
            precompressed: false,
        }
    }

    /// Serializes this configuration to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`StaticConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}
