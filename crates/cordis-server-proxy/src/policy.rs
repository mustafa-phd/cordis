//! Compiled proxy forwarding policy with target containment and encoded-separator escape guards.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{is_scheme_only, ProxyConfig, ProxyError};
use crate::headers::RESERVED_REQUEST_HEADERS;

/// Compiled target matching mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    /// Empty target: any HTTP(S)/WS(S) URL is permitted.
    Any,
    /// Scheme-only target (e.g. `"http"` or `"https"`).
    Scheme(String),
    /// URL prefix target with both raw and encoded-separator-decoded containment prefixes.
    Prefix {
        base_href: String,
        decoded_base_href: String,
    },
}

/// Compiled forwarding policy derived from [`ProxyConfig`], serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub target: String,
    pub target_kind: TargetKind,
    pub isolate_origin: bool,
    /// Lowercase `output_header -> input_source_header`.
    pub header_sources: BTreeMap<String, String>,
    /// Lowercase incoming headers excluded from direct passthrough.
    pub skip_passthrough: BTreeSet<String>,
    /// Optional upstream HTTP request and WebSocket handshake timeout in milliseconds.
    pub timeout: Option<u64>,
}

impl Policy {
    /// Validates `config` and compiles a [`Policy`].
    pub fn new(config: &ProxyConfig) -> Result<Self, ProxyError> {
        config.validate()?;

        let target_kind = if config.target.is_empty() {
            TargetKind::Any
        } else if is_scheme_only(&config.target) {
            let scheme = config.target[..config.target.len() - 1].to_ascii_lowercase();
            TargetKind::Scheme(scheme)
        } else {
            let base = Url::parse(&config.target)
                .map_err(|_| ProxyError::InvalidTarget(config.target.clone()))?;
            let decoded_base_href = decode_separator_url(&base)
                .ok_or_else(|| ProxyError::InvalidTarget(config.target.clone()))?;
            TargetKind::Prefix {
                base_href: base.as_str().to_owned(),
                decoded_base_href,
            }
        };

        let mut header_sources = BTreeMap::new();
        for (name, source) in &config.request_headers {
            let output = name.to_ascii_lowercase();
            let input = source.to_ascii_lowercase();
            if RESERVED_REQUEST_HEADERS.contains(&output.as_str()) {
                return Err(ProxyError::ReservedHeaderMapping {
                    name: name.clone(),
                    source: source.clone(),
                    reserved: output,
                });
            }
            if RESERVED_REQUEST_HEADERS.contains(&input.as_str()) {
                return Err(ProxyError::ReservedHeaderMapping {
                    name: name.clone(),
                    source: source.clone(),
                    reserved: input,
                });
            }
            if input == "cookie" && config.isolate_origin {
                return Err(ProxyError::IsolatedCookieMapping {
                    name: name.clone(),
                    source: source.clone(),
                });
            }
            header_sources.insert(output, input);
        }

        let mut skip_passthrough = BTreeSet::new();
        for (k, v) in &header_sources {
            skip_passthrough.insert(k.clone());
            skip_passthrough.insert(v.clone());
        }
        if config.isolate_origin {
            skip_passthrough.insert("cookie".to_owned());
        }

        Ok(Self {
            target: config.target.clone(),
            target_kind,
            isolate_origin: config.isolate_origin,
            header_sources,
            skip_passthrough,
            timeout: config.timeout,
        })
    }

    /// Returns `true` if `url` lies under this policy's target, including after decoding
    /// percent-encoded path separators (`%2f`/`%5c`) to block traversal escapes.
    pub fn contains(&self, url: &Url) -> bool {
        match &self.target_kind {
            TargetKind::Any => true,
            TargetKind::Scheme(scheme) => url.scheme() == scheme,
            TargetKind::Prefix {
                base_href,
                decoded_base_href,
            } => {
                if !url.as_str().starts_with(base_href) {
                    return false;
                }
                match decode_separator_url(url) {
                    Some(decoded) => decoded.starts_with(decoded_base_href),
                    None => false,
                }
            }
        }
    }

    /// Resolves an incoming request's raw `req_path` and `req_url` under `prefix` against this
    /// policy, verifying containment and that the resolved scheme is in `allowed_schemes`.
    pub fn locate(
        &self,
        req_path: &str,
        req_url: &str,
        prefix: &str,
        allowed_schemes: &[&str],
    ) -> Option<Url> {
        let stripped = req_path
            .strip_prefix(prefix)
            .unwrap_or(req_path)
            .strip_prefix('/')
            .unwrap_or_else(|| req_path.strip_prefix(prefix).unwrap_or(req_path));
        let suffix = req_url.get(req_path.len()..).unwrap_or("");
        let candidate = format!("{}{}{}", self.target, stripped, suffix);
        let url = Url::parse(&candidate).ok()?;
        if self.contains(&url) && allowed_schemes.contains(&url.scheme()) {
            Some(url)
        } else {
            None
        }
    }

    /// Serializes this policy to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`Policy`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Replaces `%2f` and `%5c` (case-insensitive) in `pathname` with `/` without regexes.
pub fn replace_encoded_separators(pathname: &str) -> String {
    let bytes = pathname.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let is_2f = b1 == b'2' && (b2 == b'f' || b2 == b'F');
            let is_5c = b1 == b'5' && (b2 == b'c' || b2 == b'C');
            if is_2f || is_5c {
                out.push('/');
                i += 3;
                continue;
            }
        }
        let ch = pathname[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_separator_url(url: &Url) -> Option<String> {
    let origin = url.origin().ascii_serialization();
    if origin == "null" {
        return None;
    }
    let decoded_path = replace_encoded_separators(url.path());
    let reparsed = Url::parse(&format!("{origin}{decoded_path}")).ok()?;
    Some(reparsed.as_str().to_owned())
}
