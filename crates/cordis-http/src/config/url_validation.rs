use std::collections::HashMap;
use std::fmt;

use cordis_spec::{ConfigValue, SchemaError, SchemaType};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::HttpError;

use super::{HttpConfig, RedirectMode, RetryConfig};

pub fn normalize_method(method: &str) -> String {
    let upper = method.to_ascii_uppercase();
    match upper.as_str() {
        "DELETE" | "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" => upper,
        _ => method.to_owned(),
    }
}

pub fn sanitize_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => sanitize_parsed_url(&parsed),
        Err(_) => sanitize_unparseable_url(url),
    }
}

fn sanitize_unparseable_url(url: &str) -> String {
    let start = if let Some(idx) = url.find("://") {
        idx + 3
    } else if url.starts_with("//") {
        2
    } else {
        return url.to_owned();
    };
    let rest = &url[start..];
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..end].rfind('@') else {
        return url.to_owned();
    };
    format!("{}{}", &url[..start], &rest[at + 1..])
}

pub fn sanitize_text(text: &str) -> String {
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        let rest = &text[scheme_end..];
        let end = rest
            .find([
                '/', '\\', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', '>', ',',
            ])
            .unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            out.get_or_insert_with(|| String::with_capacity(text.len()))
                .push_str(&text[cursor..scheme_end]);
            cursor = scheme_end + at + 1;
        } else {
            if let Some(buf) = out.as_mut() {
                buf.push_str(&text[cursor..scheme_end + end]);
            }
            cursor = scheme_end + end;
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&text[cursor..]);
            buf
        }
        None => text.to_owned(),
    }
}

pub fn sanitize_parsed_url(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_owned();
    }
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.into()
}

pub fn resolve_url(
    raw: &str,
    base_url: Option<&str>,
    params: &[(String, Option<String>)],
    is_websocket: bool,
) -> Result<Url, HttpError> {
    let mut url = match base_url {
        Some(base) => Url::parse(base)
            .map_err(|_| {
                HttpError::invalid_url(format!("Invalid base URL: {}", sanitize_url(base)))
            })?
            .join(raw)
            .map_err(|_| HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw))))?,
        None => Url::parse(raw)
            .map_err(|_| HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw))))?,
    };
    if is_websocket {
        let new_scheme = match url.scheme() {
            "http" => Some("ws"),
            "https" => Some("wss"),
            _ => None,
        };
        if let Some(s) = new_scheme {
            let _ = url.set_scheme(s);
        }
    }
    if !params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params
            .iter()
            .filter_map(|(k, v)| v.as_deref().map(|v| (k, v)))
        {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

#[inline]
pub fn redirect_changes_host_or_port(current: &Url, next: &Url) -> bool {
    next.host_str() != current.host_str()
        || next.port_or_known_default() != current.port_or_known_default()
}

#[doc(hidden)]
pub const NO_PROXY_INDEX_THRESHOLD: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNoProxyRule {
    pub domain: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortMatcher {
    Any,
    Single(u16),
    Multiple(Vec<u16>),
}

impl PortMatcher {
    fn from_port(port: Option<u16>) -> Self {
        port.map_or(Self::Any, Self::Single)
    }

    fn insert(&mut self, port: Option<u16>) {
        let Some(p) = port else {
            *self = Self::Any;
            return;
        };
        match self {
            Self::Any => {}
            Self::Single(existing) if *existing != p => {
                *self = Self::Multiple(vec![(*existing).min(p), (*existing).max(p)]);
            }
            Self::Single(_) => {}
            Self::Multiple(ports) => {
                if let Err(idx) = ports.binary_search(&p) {
                    ports.insert(idx, p);
                }
            }
        }
    }

    #[inline]
    fn matches(&self, url: &Url, cached_port: &mut Option<Option<u16>>) -> bool {
        match self {
            Self::Any => true,
            Self::Single(p) => resolve_url_port(url, cached_port) == Some(*p),
            Self::Multiple(ports) => {
                resolve_url_port(url, cached_port).is_some_and(|p| ports.contains(&p))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledNoProxyMode {
    Wildcard,
    Linear(Vec<CompiledNoProxyRule>),
    Indexed(HashMap<String, PortMatcher>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNoProxy {
    mode: CompiledNoProxyMode,
}

impl Default for CompiledNoProxy {
    fn default() -> Self {
        Self {
            mode: CompiledNoProxyMode::Linear(Vec::new()),
        }
    }
}

impl CompiledNoProxy {
    #[inline]
    pub fn is_wildcard(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Wildcard)
    }
    #[doc(hidden)]
    pub fn is_linear(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Linear(_))
    }
    #[doc(hidden)]
    pub fn is_indexed(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Indexed(_))
    }

    #[inline]
    pub fn matches(&self, url: &Url) -> bool {
        match &self.mode {
            CompiledNoProxyMode::Wildcard => true,
            CompiledNoProxyMode::Linear(rules) => {
                let Some(host) = (!rules.is_empty())
                    .then(|| normalized_url_host(url))
                    .flatten()
                else {
                    return false;
                };
                let mut port = None;
                rules.iter().any(|r| {
                    host_matches_domain_bytes(host.as_bytes(), r.domain.as_bytes(), false)
                        && r.port
                            .is_none_or(|rp| resolve_url_port(url, &mut port) == Some(rp))
                })
            }
            CompiledNoProxyMode::Indexed(index) => {
                let Some(host) = normalized_url_host(url) else {
                    return false;
                };
                let mut port = None;
                if index.get(host).is_some_and(|m| m.matches(url, &mut port)) {
                    return true;
                }
                host.bytes().enumerate().any(|(i, b)| {
                    b == b'.'
                        && !host[i + 1..].is_empty()
                        && index
                            .get(&host[i + 1..])
                            .is_some_and(|m| m.matches(url, &mut port))
                })
            }
        }
    }
}

#[inline]
fn normalized_url_host(url: &Url) -> Option<&str> {
    let raw = url.host_str()?;
    let h = raw.strip_suffix('.').unwrap_or(raw);
    (!h.is_empty()).then_some(h)
}

#[inline]
fn resolve_url_port(url: &Url, cached: &mut Option<Option<u16>>) -> Option<u16> {
    *cached.get_or_insert_with(|| url.port().or_else(|| default_port(url.scheme())))
}

fn insert_indexed_rule(
    index: &mut HashMap<String, PortMatcher>,
    domain: String,
    port: Option<u16>,
) {
    index
        .entry(domain)
        .and_modify(|m| m.insert(port))
        .or_insert_with(|| PortMatcher::from_port(port));
}

#[inline]
fn try_fast_ascii_domain(host_part: &str) -> Option<&str> {
    if !host_part.is_ascii() || host_part.starts_with('[') {
        return None;
    }
    let d = host_part
        .strip_prefix("*.")
        .or_else(|| host_part.strip_prefix('.'))
        .unwrap_or(host_part);
    let d = d.strip_suffix('.').unwrap_or(d);
    if d.is_empty()
        || !d
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    let mut last = "";
    for label in d.split('.') {
        if label.is_empty()
            || (label.len() >= 4 && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--"))
        {
            return None;
        }
        last = label;
    }
    last.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        .then_some(d)
}

fn parse_no_proxy_rule_via_url(host_part: &str, port: Option<u16>) -> Option<CompiledNoProxyRule> {
    let parsed = Url::parse(&format!("http://{host_part}")).ok()?;
    let h = parsed.host_str()?;
    let d = h
        .strip_prefix("*.")
        .or_else(|| h.strip_prefix('.'))
        .unwrap_or(h);
    let d = d.strip_suffix('.').unwrap_or(d);
    (!d.is_empty()).then(|| CompiledNoProxyRule {
        domain: d.to_owned(),
        port,
    })
}

fn bracket_bare_ipv6<'a>(raw: &'a str, owned: &'a mut String) -> &'a str {
    if raw.find(':') != raw.rfind(':') && !raw.starts_with('[') {
        *owned = format!("[{raw}]");
        owned.as_str()
    } else {
        raw
    }
}

fn split_no_proxy_entry(entry: &str) -> Option<(&str, Option<u16>)> {
    if entry.is_empty() {
        return None;
    }
    if entry.starts_with('[') {
        let close = entry.find(']')?;
        let inner = &entry[1..close];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let rest = &entry[close + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let ps = rest.strip_prefix(':')?;
            if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(ps.parse::<u16>().ok()?)
        };
        return Some((&entry[..=close], port));
    }
    let (host, port) = match entry.rfind(':') {
        Some(idx) => {
            let ps = &entry[idx + 1..];
            if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (&entry[..idx], Some(ps.parse::<u16>().ok()?))
        }
        None => (entry, None),
    };
    let valid = !host.is_empty()
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '*' | '-')
                || ('\u{0080}'..='\u{ffff}').contains(&c)
        });
    valid.then_some((host, port))
}

#[inline]
fn host_matches_domain_bytes(host: &[u8], domain: &[u8], ignore_case: bool) -> bool {
    if domain.is_empty() || host.len() < domain.len() {
        return false;
    }
    let prefix_len = host.len() - domain.len();
    if prefix_len > 0 && host[prefix_len - 1] != b'.' {
        return false;
    }
    if ignore_case {
        host[prefix_len..].eq_ignore_ascii_case(domain)
    } else {
        &host[prefix_len..] == domain
    }
}

pub fn compile_no_proxy(entries: &[String]) -> CompiledNoProxy {
    if entries.iter().any(|raw| raw == "*") {
        return CompiledNoProxy {
            mode: CompiledNoProxyMode::Wildcard,
        };
    }
    let mut linear = Vec::with_capacity(entries.len().min(NO_PROXY_INDEX_THRESHOLD));
    let mut indexed: Option<HashMap<String, PortMatcher>> = None;
    let mut owned = String::new();
    for raw in entries {
        let entry = bracket_bare_ipv6(raw, &mut owned);
        let Some((host_part, port)) = split_no_proxy_entry(entry) else {
            continue;
        };
        let Some(rule) = try_fast_ascii_domain(host_part)
            .map(|d| CompiledNoProxyRule {
                domain: d.to_ascii_lowercase(),
                port,
            })
            .or_else(|| parse_no_proxy_rule_via_url(host_part, port))
        else {
            continue;
        };
        if let Some(ref mut map) = indexed {
            insert_indexed_rule(map, rule.domain, rule.port);
        } else if linear.len() < NO_PROXY_INDEX_THRESHOLD {
            linear.push(rule);
        } else {
            let mut map = HashMap::with_capacity(entries.len());
            for ex in linear.drain(..) {
                insert_indexed_rule(&mut map, ex.domain, ex.port);
            }
            insert_indexed_rule(&mut map, rule.domain, rule.port);
            indexed = Some(map);
        }
    }
    CompiledNoProxy {
        mode: indexed.map_or(
            CompiledNoProxyMode::Linear(linear),
            CompiledNoProxyMode::Indexed,
        ),
    }
}

pub fn bypass_proxy(url: &Url, no_proxy: Option<&[String]>) -> bool {
    let Some(entries) = no_proxy.filter(|e| !e.is_empty()) else {
        return false;
    };
    let Some(host) = normalized_url_host(url) else {
        return entries.iter().any(|raw| raw == "*");
    };
    let mut port = None;
    let mut owned = String::new();
    for raw in entries {
        if raw == "*" {
            return true;
        }
        let Some((host_part, rule_port)) = split_no_proxy_entry(bracket_bare_ipv6(raw, &mut owned))
        else {
            continue;
        };
        if rule_port.is_some_and(|rp| resolve_url_port(url, &mut port) != Some(rp)) {
            continue;
        }
        if let Some(fast) = try_fast_ascii_domain(host_part) {
            if host_matches_domain_bytes(host.as_bytes(), fast.as_bytes(), true) {
                return true;
            }
            continue;
        }
        if parse_no_proxy_rule_via_url(host_part, rule_port)
            .is_some_and(|r| host_matches_domain_bytes(host.as_bytes(), r.domain.as_bytes(), false))
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Schema & Validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config field `{}`: {}", self.field, self.message)
    }
}
impl std::error::Error for ConfigValidationError {}

fn val_err(field: &str, message: impl Into<String>) -> ConfigValidationError {
    ConfigValidationError {
        field: field.to_owned(),
        message: message.into(),
    }
}

pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
    if let Some(factor) = config.retry.as_ref().and_then(|r| r.backoff_factor)
        && (!factor.is_finite() || factor < 1.0)
    {
        return Err(val_err(
            "retry.backoffFactor",
            "backoffFactor must be a finite number >= 1",
        ));
    }
    if config
        .no_proxy
        .as_ref()
        .is_some_and(|np| np.iter().any(String::is_empty))
    {
        return Err(val_err(
            "noProxy",
            "noProxy entries must be non-empty strings",
        ));
    }
    if let Some(ref tls) = config.tls {
        if tls.custom_ca_certs_pem.iter().any(Vec::is_empty) {
            return Err(val_err("tls", "custom CA PEM entry must not be empty"));
        }
        if tls.custom_ca_certs_der.iter().any(Vec::is_empty) {
            return Err(val_err("tls", "custom CA DER entry must not be empty"));
        }
        if let Some(ref id) = tls.client_identity {
            match id {
                crate::tls::ClientIdentity::Pem {
                    cert_chain_pem,
                    private_key_pem,
                } => {
                    if cert_chain_pem.is_empty() {
                        return Err(val_err(
                            "tls.clientIdentity",
                            "client PEM certificate chain must not be empty",
                        ));
                    }
                    if private_key_pem.is_empty() {
                        return Err(val_err(
                            "tls.clientIdentity",
                            "client PEM private key must not be empty",
                        ));
                    }
                }
                crate::tls::ClientIdentity::PemBundle { pem } if pem.is_empty() => {
                    return Err(val_err(
                        "tls.clientIdentity",
                        "client PEM bundle must not be empty",
                    ));
                }
                crate::tls::ClientIdentity::Der {
                    cert_chain_der,
                    private_key_der,
                } => {
                    if cert_chain_der.is_empty() {
                        return Err(val_err(
                            "tls.clientIdentity",
                            "client DER certificate chain must not be empty",
                        ));
                    }
                    if cert_chain_der.iter().any(Vec::is_empty) {
                        return Err(val_err(
                            "tls.clientIdentity",
                            "client DER certificate entry must not be empty",
                        ));
                    }
                    if private_key_der.is_empty() {
                        return Err(val_err(
                            "tls.clientIdentity",
                            "client DER private key must not be empty",
                        ));
                    }
                }
                _ => {}
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        crate::tls::build_rustls_client_config(tls, vec![b"http/1.1".to_vec()])
            .map_err(|e| val_err("tls", e.to_string()))?;
    }
    Ok(())
}

pub fn http_config_schema(allow_base_url: bool) -> SchemaType {
    let str_s = || SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    };
    let u64_s = || SchemaType::Number {
        min: Some(0.0),
        max: Some(u64::MAX as f64),
        integer: true,
    };
    let usize_s = || SchemaType::Number {
        min: Some(0.0),
        max: Some(usize::MAX as f64),
        integer: true,
    };

    let retry_schema = SchemaType::object()
        .field(
            "maxRetries",
            SchemaType::Number {
                min: Some(0.0),
                max: Some(u32::MAX as f64),
                integer: true,
            },
            false,
        )
        .field("delay", u64_s(), false)
        .field("maxDelay", u64_s(), false)
        .field(
            "backoffFactor",
            SchemaType::Number {
                min: Some(1.0),
                max: None,
                integer: false,
            },
            false,
        )
        .field("jitter", SchemaType::Boolean, false)
        .field(
            "methods",
            SchemaType::Array {
                items: Box::new(str_s()),
                max_items: None,
            },
            false,
        )
        .field(
            "statusCodes",
            SchemaType::Array {
                items: Box::new(SchemaType::Number {
                    min: Some(0.0),
                    max: Some(u16::MAX as f64),
                    integer: true,
                }),
                max_items: None,
            },
            false,
        )
        .lenient()
        .build();

    let mut b = SchemaType::object();
    if allow_base_url {
        b = b.field("baseUrl", str_s(), false);
    }
    b.field(
        "headers",
        SchemaType::Map {
            values: Box::new(str_s()),
        },
        false,
    )
    .field("timeout", u64_s(), false)
    .field("connectTimeout", u64_s(), false)
    .field("headersTimeout", u64_s(), false)
    .field("bodyTimeout", u64_s(), false)
    .field(
        "redirect",
        SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: Some(vec!["follow".into(), "manual".into(), "error".into()]),
        },
        false,
    )
    .field("maxRedirects", usize_s(), false)
    .field("maxBodyBytes", usize_s(), false)
    .field("maxSseEventBytes", usize_s(), false)
    .field("autoDecompress", SchemaType::Boolean, false)
    .field("maxDecompressionRatio", usize_s(), false)
    .field("keepAlive", SchemaType::Boolean, false)
    .field("proxyAgent", str_s(), false)
    .field(
        "noProxy",
        SchemaType::Array {
            items: Box::new(SchemaType::String {
                min_len: Some(1),
                max_len: None,
                one_of: None,
            }),
            max_items: None,
        },
        false,
    )
    .field(
        "retry",
        SchemaType::Optional {
            inner: Box::new(retry_schema),
        },
        false,
    )
    .lenient()
    .build()
}

pub fn validate_raw_config_json(
    value: &ConfigValue,
    allow_base_url: bool,
) -> Result<HttpConfig, ConfigValidationError> {
    http_config_schema(allow_base_url)
        .validate(value)
        .map_err(|err: SchemaError| {
            let field = if err.path == "$" {
                "<root>".to_owned()
            } else {
                err.path.strip_prefix("$.").unwrap_or(&err.path).to_owned()
            };
            ConfigValidationError {
                field,
                message: err.message,
            }
        })?;

    let mut cfg = HttpConfig::default();
    if allow_base_url && let Some(s) = value.get("baseUrl").and_then(ConfigValue::as_str) {
        cfg.base_url = Some(s.to_owned());
    }
    if let Some(entries) = value.get("headers").and_then(ConfigValue::as_object) {
        for (k, val) in entries {
            if let Some(s) = val.as_str() {
                cfg.headers.insert(k.clone(), Some(s.to_owned()));
            }
        }
    }
    if let Some(v) = value.get("timeout") {
        cfg.timeout = Some(parse_natural_u64(v, "timeout")?);
    }
    if let Some(v) = value.get("connectTimeout") {
        cfg.connect_timeout = Some(parse_natural_u64(v, "connectTimeout")?);
    }
    if let Some(v) = value.get("headersTimeout") {
        cfg.headers_timeout = Some(parse_natural_u64(v, "headersTimeout")?);
    }
    if let Some(v) = value.get("bodyTimeout") {
        cfg.body_timeout = Some(parse_natural_u64(v, "bodyTimeout")?);
    }
    if let Some(v) = value.get("redirect") {
        cfg.redirect = Some(match v.as_str() {
            Some("follow") => RedirectMode::Follow,
            Some("manual") => RedirectMode::Manual,
            Some("error") => RedirectMode::Error,
            _ => {
                return Err(val_err(
                    "redirect",
                    "expected one of \"follow\", \"manual\", \"error\"",
                ));
            }
        });
    }
    if let Some(v) = value.get("maxRedirects") {
        cfg.max_redirects = Some(parse_natural_usize(v, "maxRedirects")?);
    }
    if let Some(v) = value.get("maxBodyBytes") {
        cfg.max_body_bytes = Some(parse_natural_usize(v, "maxBodyBytes")?);
    }
    if let Some(v) = value.get("maxSseEventBytes") {
        cfg.max_sse_event_bytes = Some(parse_natural_usize(v, "maxSseEventBytes")?);
    }
    if let Some(ConfigValue::Bool(b)) = value.get("autoDecompress") {
        cfg.auto_decompress = Some(*b);
    }
    if let Some(v) = value.get("maxDecompressionRatio") {
        cfg.max_decompression_ratio = Some(parse_natural_usize(v, "maxDecompressionRatio")?);
    }
    if let Some(ConfigValue::Bool(b)) = value.get("keepAlive") {
        cfg.keep_alive = Some(*b);
    }
    if let Some(s) = value.get("proxyAgent").and_then(ConfigValue::as_str) {
        cfg.proxy_agent = Some(s.to_owned());
    }
    if let Some(arr) = value.get("noProxy").and_then(ConfigValue::as_array) {
        cfg.no_proxy = Some(
            arr.iter()
                .filter_map(|i| i.as_str().map(str::to_owned))
                .collect(),
        );
        cfg.precompile_no_proxy();
    }
    if let Some(v) = value.get("retry")
        && !matches!(v, ConfigValue::Null)
    {
        let mut r = RetryConfig::default();
        if let Some(mr) = v.get("maxRetries") {
            r.max_retries = Some(parse_natural_u64(mr, "retry.maxRetries")? as u32);
        }
        if let Some(d) = v.get("delay") {
            r.delay = Some(parse_natural_u64(d, "retry.delay")?);
        }
        if let Some(md) = v.get("maxDelay") {
            r.max_delay = Some(parse_natural_u64(md, "retry.maxDelay")?);
        }
        if let Some(bf) = v.get("backoffFactor") {
            r.backoff_factor = Some(parse_finite_f64(bf, "retry.backoffFactor")?);
        }
        if let Some(ConfigValue::Bool(j)) = v.get("jitter") {
            r.jitter = Some(*j);
        }
        if let Some(arr) = v.get("methods").and_then(ConfigValue::as_array) {
            r.methods = Some(
                arr.iter()
                    .filter_map(|i| i.as_str().map(str::to_owned))
                    .collect(),
            );
        }
        if let Some(arr) = v.get("statusCodes").and_then(ConfigValue::as_array) {
            r.status_codes = Some(
                arr.iter()
                    .map(|item| Ok(parse_natural_u64(item, "retry.statusCodes")? as u16))
                    .collect::<Result<Vec<_>, ConfigValidationError>>()?,
            );
        }
        cfg.retry = Some(r);
    }
    validate_http_config(&cfg)?;
    Ok(cfg)
}

fn parse_natural_u64(v: &ConfigValue, field: &str) -> Result<u64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) if *i >= 0 => Ok(*i as u64),
        ConfigValue::Float(f)
            if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= u64::MAX as f64 =>
        {
            Ok(*f as u64)
        }
        _ => Err(val_err(field, "expected non-negative integer")),
    }
}

fn parse_natural_usize(v: &ConfigValue, field: &str) -> Result<usize, ConfigValidationError> {
    usize::try_from(parse_natural_u64(v, field)?)
        .map_err(|_| val_err(field, format!("{field} exceeds supported range")))
}

fn parse_finite_f64(v: &ConfigValue, field: &str) -> Result<f64, ConfigValidationError> {
    match v {
        ConfigValue::Int(i) => Ok(*i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(*f),
        _ => Err(val_err(field, "expected finite number")),
    }
}
