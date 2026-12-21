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

/// Compiled `noProxy` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNoProxyRule {
    pub domain: String,
    pub dot_domain: String,
    pub port: Option<u16>,
}

/// Compiled `noProxy` rule set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledNoProxy {
    pub has_wildcard: bool,
    pub rules: Vec<CompiledNoProxyRule>,
}

impl CompiledNoProxy {
    /// Returns `true` if `url` matches this compiled `noProxy` rule set and should bypass
    /// `proxy_agent`. Performs zero heap allocations on the hot path.
    #[inline]
    pub fn matches(&self, url: &Url) -> bool {
        if self.has_wildcard {
            return true;
        }
        if self.rules.is_empty() {
            return false;
        }
        let Some(raw_host) = url.host_str() else {
            return false;
        };
        let hostname = raw_host.strip_suffix('.').unwrap_or(raw_host).as_bytes();
        let host_len = hostname.len();
        if host_len == 0 {
            return false;
        }
        let host_last = hostname[host_len - 1];
        let mut port: Option<Option<u16>> = None;

        for rule in &self.rules {
            let domain = rule.domain.as_bytes();
            let Some(&domain_last) = domain.last() else {
                continue;
            };
            let domain_len = domain.len();
            if host_len < domain_len || host_last != domain_last {
                continue;
            }
            let prefix_len = host_len - domain_len;
            if prefix_len > 0 && hostname[prefix_len - 1] != b'.' {
                continue;
            }
            if &hostname[prefix_len..] != domain {
                continue;
            }
            if let Some(rule_port) = rule.port {
                let resolved_port =
                    *port.get_or_insert_with(|| url.port().or_else(|| default_port(url.scheme())));
                if resolved_port != Some(rule_port) {
                    continue;
                }
            }
            return true;
        }
        false
    }
}

/// Compiles `noProxy` host/port patterns into a [`CompiledNoProxy`] matcher.
pub fn compile_no_proxy(entries: &[String]) -> CompiledNoProxy {
    let mut rules = Vec::new();
    let mut has_wildcard = false;

    for raw in entries {
        if raw == "*" {
            has_wildcard = true;
            break;
        }
        let owned;
        let entry = if raw.find(':') != raw.rfind(':') && !raw.starts_with('[') {
            owned = format!("[{raw}]");
            owned.as_str()
        } else {
            raw.as_str()
        };

        let Some((host_part, port)) = split_no_proxy_entry(entry) else {
            continue;
        };

        let Ok(parsed) = Url::parse(&format!("http://{host_part}")) else {
            continue;
        };
        let Some(hostname) = parsed.host_str() else {
            continue;
        };
        let domain = hostname
            .strip_prefix("*.")
            .or_else(|| hostname.strip_prefix('.'))
            .unwrap_or(hostname);
        let domain = domain.strip_suffix('.').unwrap_or(domain).to_owned();
        if domain.is_empty() {
            continue;
        }

        rules.push(CompiledNoProxyRule {
            dot_domain: format!(".{domain}"),
            domain,
            port,
        });
    }

    CompiledNoProxy {
        has_wildcard,
        rules,
    }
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

/// Returns `true` if `url` matches any entry in `no_proxy` and should bypass `proxy_agent`.
pub fn bypass_proxy(url: &Url, no_proxy: Option<&[String]>) -> bool {
    let Some(entries) = no_proxy else {
        return false;
    };
    if entries.is_empty() {
        return false;
    }
    compile_no_proxy(entries).matches(url)
}
