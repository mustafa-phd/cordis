use std::collections::HashMap;

use url::Url;

use crate::error::HttpError;

/// Normalizes standard HTTP methods per Fetch spec (`DELETE`, `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`).
pub fn normalize_method(method: &str) -> String {
    let upper = method.to_ascii_uppercase();
    match upper.as_str() {
        "DELETE" | "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" => upper,
        _ => method.to_owned(),
    }
}

/// Strips embedded username and password credentials from a URL string for safe diagnostics.
///
/// Uses a zero-regex fallback when `url` cannot be parsed by [`Url::parse`] so malformed URLs
/// still have authority userinfo before `@` redacted.
pub fn sanitize_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => sanitize_parsed_url(&parsed),
        Err(_) => sanitize_unparseable_url(url),
    }
}

fn sanitize_unparseable_url(url: &str) -> String {
    let authority_start = if let Some(idx) = url.find("://") {
        idx + 3
    } else if url.starts_with("//") {
        2
    } else {
        return url.to_owned();
    };

    let rest = &url[authority_start..];
    let authority_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];

    let Some(at_pos) = authority.rfind('@') else {
        return url.to_owned();
    };

    let mut out = String::with_capacity(url.len().saturating_sub(at_pos + 1));
    out.push_str(&url[..authority_start]);
    out.push_str(&rest[at_pos + 1..]);
    out
}

/// Redacts embedded URL credentials (`scheme://user:pass@host`) inside arbitrary diagnostic text
/// without using regular expressions.
pub fn sanitize_text(text: &str) -> String {
    let mut out: Option<String> = None;
    let mut cursor = 0usize;

    while let Some(rel_sep) = text[cursor..].find("://") {
        let scheme_end = cursor + rel_sep + 3;
        let rest = &text[scheme_end..];
        let authority_end = rest
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '\\'
                        | '?'
                        | '#'
                        | ' '
                        | '\t'
                        | '\r'
                        | '\n'
                        | '"'
                        | '\''
                        | ')'
                        | '>'
                        | ','
                )
            })
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[cursor..scheme_end]);
            cursor = scheme_end + at_pos + 1;
        } else {
            if let Some(buf) = out.as_mut() {
                buf.push_str(&text[cursor..scheme_end + authority_end]);
            }
            cursor = scheme_end + authority_end;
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

/// Strips embedded username and password credentials from a parsed [`Url`].
pub fn sanitize_parsed_url(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_owned();
    }
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.into()
}

/// Resolves a target URL against optional `base_url`, rewrites `http(s)` to `ws(s)` for WebSockets,
/// and appends non-null query parameters.
pub fn resolve_url(
    raw: &str,
    base_url: Option<&str>,
    params: &[(String, Option<String>)],
    is_websocket: bool,
) -> Result<Url, HttpError> {
    let mut url = match base_url {
        Some(base) => {
            let base_parsed = Url::parse(base).map_err(|_| {
                HttpError::invalid_url(format!("Invalid base URL: {}", sanitize_url(base)))
            })?;
            base_parsed.join(raw).map_err(|_| {
                HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw)))
            })?
        }
        None => Url::parse(raw)
            .map_err(|_| HttpError::invalid_url(format!("Invalid URL: {}", sanitize_url(raw))))?,
    };

    if is_websocket {
        match url.scheme() {
            "http" => {
                let _ = url.set_scheme("ws");
            }
            "https" => {
                let _ = url.set_scheme("wss");
            }
            _ => {}
        }
    }

    if !params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in params {
            if let Some(val) = value {
                pairs.append_pair(key, val);
            }
        }
    }

    Ok(url)
}

/// Default port for a URL scheme.
pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// Returns `true` if a redirect target changes host or resolved port relative to `current`.
#[inline]
pub(crate) fn redirect_changes_host_or_port(current: &Url, next: &Url) -> bool {
    next.host_str() != current.host_str()
        || next.port_or_known_default() != current.port_or_known_default()
}

/// Maximum number of compiled `noProxy` rules kept in the contiguous linear fast path
/// before switching to the `HashMap` suffix index.
pub(crate) const NO_PROXY_INDEX_THRESHOLD: usize = 16;

/// Compiled `noProxy` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNoProxyRule {
    pub domain: String,
    pub port: Option<u16>,
}

/// Port restriction set associated with a single normalized domain in the suffix index.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortMatcher {
    /// Unrestricted: matches any port and subsumes any specific port rules.
    Any,
    /// Single specific port without heap allocation.
    Single(u16),
    /// Sorted, deduplicated list of specific ports.
    Multiple(Vec<u16>),
}

impl PortMatcher {
    #[inline]
    fn from_port(port: Option<u16>) -> Self {
        match port {
            None => Self::Any,
            Some(p) => Self::Single(p),
        }
    }

    fn insert(&mut self, port: Option<u16>) {
        let Some(p) = port else {
            *self = Self::Any;
            return;
        };
        match self {
            Self::Any => {}
            Self::Single(existing) => {
                if *existing != p {
                    let lo = (*existing).min(p);
                    let hi = (*existing).max(p);
                    *self = Self::Multiple(vec![lo, hi]);
                }
            }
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
            Self::Single(rule_port) => resolve_url_port(url, cached_port) == Some(*rule_port),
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

/// Compiled `noProxy` rule set.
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
    /// Returns `true` if this matcher contains a catch-all `*` rule.
    #[inline]
    pub fn is_wildcard(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Wildcard)
    }

    #[cfg(test)]
    pub(crate) fn is_linear(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Linear(_))
    }

    #[cfg(test)]
    pub(crate) fn is_indexed(&self) -> bool {
        matches!(self.mode, CompiledNoProxyMode::Indexed(_))
    }

    /// Returns `true` if `url` matches this compiled `noProxy` rule set and should bypass
    /// `proxy_agent`. Performs zero heap allocations on the hot path.
    #[inline]
    pub fn matches(&self, url: &Url) -> bool {
        match &self.mode {
            CompiledNoProxyMode::Wildcard => true,
            CompiledNoProxyMode::Linear(rules) => {
                if rules.is_empty() {
                    return false;
                }
                let Some(hostname) = normalized_url_host(url) else {
                    return false;
                };
                let host_bytes = hostname.as_bytes();
                let host_len = host_bytes.len();
                let host_last = host_bytes[host_len - 1];
                let mut port: Option<Option<u16>> = None;

                for rule in rules {
                    let domain = rule.domain.as_bytes();
                    let Some(&domain_last) = domain.last() else {
                        continue;
                    };
                    let domain_len = domain.len();
                    if host_len < domain_len || host_last != domain_last {
                        continue;
                    }
                    let prefix_len = host_len - domain_len;
                    if prefix_len > 0 && host_bytes[prefix_len - 1] != b'.' {
                        continue;
                    }
                    if &host_bytes[prefix_len..] != domain {
                        continue;
                    }
                    if let Some(rule_port) = rule.port
                        && resolve_url_port(url, &mut port) != Some(rule_port)
                    {
                        continue;
                    }
                    return true;
                }
                false
            }
            CompiledNoProxyMode::Indexed(index) => {
                let Some(hostname) = normalized_url_host(url) else {
                    return false;
                };
                let mut port: Option<Option<u16>> = None;

                if let Some(port_matcher) = index.get(hostname)
                    && port_matcher.matches(url, &mut port)
                {
                    return true;
                }
                for (idx, b) in hostname.bytes().enumerate() {
                    if b == b'.' {
                        let suffix = &hostname[idx + 1..];
                        if !suffix.is_empty()
                            && let Some(port_matcher) = index.get(suffix)
                            && port_matcher.matches(url, &mut port)
                        {
                            return true;
                        }
                    }
                }
                false
            }
        }
    }
}

#[inline]
fn normalized_url_host(url: &Url) -> Option<&str> {
    let raw_host = url.host_str()?;
    let hostname = raw_host.strip_suffix('.').unwrap_or(raw_host);
    if hostname.is_empty() {
        None
    } else {
        Some(hostname)
    }
}

#[inline]
fn resolve_url_port(url: &Url, cached: &mut Option<Option<u16>>) -> Option<u16> {
    *cached.get_or_insert_with(|| url.port().or_else(|| default_port(url.scheme())))
}

#[inline]
fn insert_indexed_rule(
    index: &mut HashMap<String, PortMatcher>,
    domain: String,
    port: Option<u16>,
) {
    index
        .entry(domain)
        .and_modify(|matcher| matcher.insert(port))
        .or_insert_with(|| PortMatcher::from_port(port));
}

/// Fast zero-allocation domain extraction for standard ASCII hostnames (excluding IPv4, IPv6,
/// Punycode `xn--`, underscores, wildcards inside labels, and empty labels). Returns `None`
/// for anything that requires full WHATWG `Url::parse` normalization.
#[inline]
fn try_fast_ascii_domain(host_part: &str) -> Option<&str> {
    if !host_part.is_ascii() || host_part.starts_with('[') {
        return None;
    }
    let domain = host_part
        .strip_prefix("*.")
        .or_else(|| host_part.strip_prefix('.'))
        .unwrap_or(host_part);
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() {
        return None;
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty() {
            return None;
        }
        if label.len() >= 4 && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--") {
            return None;
        }
        last_label = label;
    }
    if !last_label
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
    {
        return None;
    }
    Some(domain)
}

fn parse_no_proxy_rule_via_url(host_part: &str, port: Option<u16>) -> Option<CompiledNoProxyRule> {
    let parsed = Url::parse(&format!("http://{host_part}")).ok()?;
    let hostname = parsed.host_str()?;
    let domain = hostname
        .strip_prefix("*.")
        .or_else(|| hostname.strip_prefix('.'))
        .unwrap_or(hostname);
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() {
        return None;
    }
    Some(CompiledNoProxyRule {
        domain: domain.to_owned(),
        port,
    })
}

fn parse_no_proxy_entry(raw: &str) -> Option<CompiledNoProxyRule> {
    let owned;
    let entry = if raw.find(':') != raw.rfind(':') && !raw.starts_with('[') {
        owned = format!("[{raw}]");
        owned.as_str()
    } else {
        raw
    };

    let (host_part, port) = split_no_proxy_entry(entry)?;
    if let Some(fast_domain) = try_fast_ascii_domain(host_part) {
        return Some(CompiledNoProxyRule {
            domain: fast_domain.to_ascii_lowercase(),
            port,
        });
    }
    parse_no_proxy_rule_via_url(host_part, port)
}

/// Compiles `noProxy` host/port patterns into a [`CompiledNoProxy`] matcher.
pub fn compile_no_proxy(entries: &[String]) -> CompiledNoProxy {
    if entries.iter().any(|raw| raw == "*") {
        return CompiledNoProxy {
            mode: CompiledNoProxyMode::Wildcard,
        };
    }

    let mut linear = Vec::with_capacity(entries.len().min(NO_PROXY_INDEX_THRESHOLD));
    let mut indexed: Option<HashMap<String, PortMatcher>> = None;

    for raw in entries {
        let Some(rule) = parse_no_proxy_entry(raw) else {
            continue;
        };

        if let Some(ref mut map) = indexed {
            insert_indexed_rule(map, rule.domain, rule.port);
        } else if linear.len() < NO_PROXY_INDEX_THRESHOLD {
            linear.push(rule);
        } else {
            let mut map = HashMap::with_capacity(entries.len());
            for existing in linear.drain(..) {
                insert_indexed_rule(&mut map, existing.domain, existing.port);
            }
            insert_indexed_rule(&mut map, rule.domain, rule.port);
            indexed = Some(map);
        }
    }

    let mode = match indexed {
        Some(map) => CompiledNoProxyMode::Indexed(map),
        None => CompiledNoProxyMode::Linear(linear),
    };
    CompiledNoProxy { mode }
}

fn split_no_proxy_entry(entry: &str) -> Option<(&str, Option<u16>)> {
    if entry.is_empty() {
        return None;
    }

    if entry.starts_with('[') {
        let close = entry.find(']')?;
        let host = &entry[..=close];
        let inner = &entry[1..close];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let rest = &entry[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }

    let (host, port_opt) = match entry.rfind(':') {
        Some(idx) => {
            let port_str = &entry[idx + 1..];
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            (&entry[..idx], Some(port))
        }
        None => (entry, None),
    };

    if host.is_empty() {
        return None;
    }
    let valid_host = host.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '*' | '-')
            || ('\u{0080}'..='\u{ffff}').contains(&c)
    });
    if !valid_host {
        return None;
    }

    Some((host, port_opt))
}

#[inline]
fn host_matches_domain_bytes(
    host_bytes: &[u8],
    domain_bytes: &[u8],
    ignore_ascii_case: bool,
) -> bool {
    let host_len = host_bytes.len();
    let domain_len = domain_bytes.len();
    if domain_len == 0 || host_len < domain_len {
        return false;
    }
    let host_last = host_bytes[host_len - 1];
    let domain_last = domain_bytes[domain_len - 1];
    if ignore_ascii_case {
        if host_last != domain_last.to_ascii_lowercase() {
            return false;
        }
    } else if host_last != domain_last {
        return false;
    }
    let prefix_len = host_len - domain_len;
    if prefix_len > 0 && host_bytes[prefix_len - 1] != b'.' {
        return false;
    }
    if ignore_ascii_case {
        host_bytes[prefix_len..].eq_ignore_ascii_case(domain_bytes)
    } else {
        &host_bytes[prefix_len..] == domain_bytes
    }
}

/// Returns `true` if `url` matches any entry in `no_proxy` and should bypass `proxy_agent`.
///
/// Evaluates `no_proxy` in a single streaming pass with early exit on first match, avoiding
/// full rule-list compilation allocations.
pub fn bypass_proxy(url: &Url, no_proxy: Option<&[String]>) -> bool {
    let Some(entries) = no_proxy else {
        return false;
    };
    if entries.is_empty() {
        return false;
    }

    let Some(hostname) = normalized_url_host(url) else {
        return entries.iter().any(|raw| raw == "*");
    };
    let host_bytes = hostname.as_bytes();
    let mut port: Option<Option<u16>> = None;

    for raw in entries {
        if raw == "*" {
            return true;
        }

        let owned;
        let entry = if raw.find(':') != raw.rfind(':') && !raw.starts_with('[') {
            owned = format!("[{raw}]");
            owned.as_str()
        } else {
            raw.as_str()
        };

        let Some((host_part, rule_port)) = split_no_proxy_entry(entry) else {
            continue;
        };

        if let Some(required_port) = rule_port
            && resolve_url_port(url, &mut port) != Some(required_port)
        {
            continue;
        }

        if let Some(fast_domain) = try_fast_ascii_domain(host_part) {
            if host_matches_domain_bytes(host_bytes, fast_domain.as_bytes(), true) {
                return true;
            }
            continue;
        }

        let Some(rule) = parse_no_proxy_rule_via_url(host_part, rule_port) else {
            continue;
        };
        if host_matches_domain_bytes(host_bytes, rule.domain.as_bytes(), false) {
            return true;
        }
    }

    false
}
