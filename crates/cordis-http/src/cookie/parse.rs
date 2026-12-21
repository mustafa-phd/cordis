use std::net::IpAddr;

use url::Url;

use super::types::{SameSite, StoredCookie};

/// Returns the current Unix timestamp in seconds (`0` on `wasm32` where `SystemTime::now` panics).
pub(crate) fn now_unix_secs() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

pub(super) fn normalized_request_host(url: &Url) -> Option<String> {
    let raw = url.host_str()?;
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

pub(super) fn is_ip_literal(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.parse::<IpAddr>().is_ok()
}

/// Computes the RFC 6265 §5.1.4 default cookie path for a request URI path.
pub(crate) fn default_cookie_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".to_owned();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => request_path[..idx].to_owned(),
    }
}

/// Checks RFC 6265 §5.1.4 path-matching rules.
pub(crate) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    if req == cookie_path {
        return true;
    }
    if !req.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// Checks RFC 6265 §5.1.3 domain-matching rules (both `host` and `domain` are lowercase,
/// without leading or trailing dots).
fn domain_matches(req_host: &str, attr_domain: &str) -> bool {
    if req_host == attr_domain {
        return true;
    }
    if is_ip_literal(req_host) {
        return false;
    }
    req_host.len() > attr_domain.len()
        && req_host.ends_with(attr_domain)
        && req_host.as_bytes()[req_host.len() - attr_domain.len() - 1] == b'.'
}

pub(super) fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !matches!(b, b';' | b'=' | b','))
}

pub(super) fn is_valid_cookie_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) || b >= 0x80)
        && !value.bytes().any(|b| matches!(b, b';' | b'\r' | b'\n'))
}

pub(super) fn is_valid_cookie_path(path: &str) -> bool {
    path.starts_with('/') && !path.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Validates RFC 6265bis §4.1.3 `__Secure-` and `__Host-` cookie name prefix invariants.
pub(super) fn has_valid_cookie_prefix(
    name: &str,
    is_secure_origin: bool,
    secure: bool,
    host_only: bool,
    path: &str,
) -> bool {
    if starts_with_ignore_ascii_case(name, "__secure-") {
        return is_secure_origin && secure;
    }
    if starts_with_ignore_ascii_case(name, "__host-") {
        return is_secure_origin && secure && host_only && path == "/";
    }
    true
}

/// Validates and normalizes a persisted cookie domain from a `postcard` snapshot.
pub(super) fn normalize_snapshot_domain(raw: &str, host_only: bool) -> Option<String> {
    let trimmed = raw.strip_prefix('.').unwrap_or(raw);
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'))
    {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    if (normalized.contains(':') || normalized.contains('[') || normalized.contains(']'))
        && !is_ip_literal(&normalized)
    {
        return None;
    }
    if !host_only && (is_ip_literal(&normalized) || !normalized.contains('.')) {
        return None;
    }
    Some(normalized)
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t')
}

/// Parses an HTTP `Expires` attribute value using `httpdate`, also handling hyphenated
/// 4-digit-year dates common in cookies (e.g. `Wed, 21-Oct-2035 07:28:00 GMT`).
fn parse_cookie_expires(raw: &str) -> Option<i64> {
    let trimmed = trim_ows(raw);
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(st) = httpdate::parse_http_date(trimmed) {
        return system_time_to_unix_secs(st);
    }
    // Normalize `DD-Mon-YYYY` to `DD Mon YYYY` without regex.
    let normalized = normalize_hyphenated_cookie_date(trimmed)?;
    let st = httpdate::parse_http_date(&normalized).ok()?;
    system_time_to_unix_secs(st)
}

fn normalize_hyphenated_cookie_date(s: &str) -> Option<String> {
    // Look for `, DD-Mon-YYYY ` pattern and replace the two hyphens with spaces.
    let comma = s.find(',')?;
    let after_comma = s[comma + 1..].trim_start();
    let (date_part, rest) = after_comma.split_once(' ')?;
    let mut dmy = date_part.split('-');
    let day = dmy.next()?;
    let mon = dmy.next()?;
    let year = dmy.next()?;
    if dmy.next().is_some() || year.len() != 4 {
        return None;
    }
    Some(format!("{}, {day} {mon} {year} {rest}", &s[..comma]))
}

fn system_time_to_unix_secs(st: std::time::SystemTime) -> Option<i64> {
    match st.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

/// Zero-regex byte-level RFC 6265bis `Set-Cookie` header parser (assumes a secure origin
/// for standalone callers; use [`MemoryCookieJar::store_response_cookies_at`] for scheme-aware
/// origin enforcement).
pub fn parse_set_cookie(
    header: &str,
    req_host: &str,
    req_path: &str,
    now_unix_secs: i64,
) -> Option<StoredCookie> {
    parse_set_cookie_for_origin(header, req_host, req_path, now_unix_secs, true)
}

/// Zero-regex byte-level RFC 6265bis `Set-Cookie` header parser with explicit origin security.
pub(super) fn parse_set_cookie_for_origin(
    header: &str,
    req_host: &str,
    req_path: &str,
    now_unix_secs: i64,
    is_secure_origin: bool,
) -> Option<StoredCookie> {
    let mut segments = header.split(';');
    let name_value = segments.next()?;
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = trim_ows(raw_name);
    let value = trim_ows(raw_value);

    if !is_valid_cookie_name(name) || !is_valid_cookie_value(value) {
        return None;
    }

    let mut domain_attr: Option<String> = None;
    let mut path_attr: Option<String> = None;
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<SameSite> = None;

    for raw_attr in segments {
        let attr = trim_ows(raw_attr);
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((k, v)) => (trim_ows(k), trim_ows(v)),
            None => (attr, ""),
        };

        if attr_name.eq_ignore_ascii_case("max-age") {
            if let Some(delta) = parse_max_age(attr_val) {
                max_age = Some(delta);
            }
        } else if attr_name.eq_ignore_ascii_case("expires") {
            if let Some(ts) = parse_cookie_expires(attr_val) {
                expires = Some(ts);
            }
        } else if attr_name.eq_ignore_ascii_case("domain") {
            let stripped = attr_val.strip_prefix('.').unwrap_or(attr_val);
            let stripped = stripped.strip_suffix('.').unwrap_or(stripped);
            if !stripped.is_empty() {
                domain_attr = Some(stripped.to_ascii_lowercase());
            }
        } else if attr_name.eq_ignore_ascii_case("path") {
            if is_valid_cookie_path(attr_val) {
                path_attr = Some(attr_val.to_owned());
            }
        } else if attr_name.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr_name.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if attr_name.eq_ignore_ascii_case("samesite") {
            if attr_val.eq_ignore_ascii_case("strict") {
                same_site = Some(SameSite::Strict);
            } else if attr_val.eq_ignore_ascii_case("lax") {
                same_site = Some(SameSite::Lax);
            } else if attr_val.eq_ignore_ascii_case("none") {
                same_site = Some(SameSite::None);
            }
        }
    }

    let (domain, host_only) = match domain_attr {
        Some(attr_dom) => {
            // Reject IP literal Domain attributes and single-label top-level Domain attributes.
            if is_ip_literal(&attr_dom) || !attr_dom.contains('.') {
                return None;
            }
            if !domain_matches(req_host, &attr_dom) {
                return None;
            }
            (attr_dom, false)
        }
        None => (req_host.to_owned(), true),
    };

    // RFC 6265bis §5.6 & §5.7: non-secure origins cannot set `Secure` cookies.
    if secure && !is_secure_origin {
        return None;
    }

    let path = path_attr.unwrap_or_else(|| default_cookie_path(req_path));

    // RFC 6265bis §4.1.3: enforce `__Secure-` and `__Host-` prefix invariants.
    if !has_valid_cookie_prefix(name, is_secure_origin, secure, host_only, &path) {
        return None;
    }

    // RFC 6265 §5.3: Max-Age takes precedence over Expires.
    let expires_at_unix_secs = match max_age {
        Some(delta) if delta <= 0 => Some(i64::MIN),
        Some(delta) => Some(now_unix_secs.saturating_add(delta)),
        None => expires,
    };

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_at_unix_secs,
        created_seq: 0,
    })
}

fn parse_max_age(val: &str) -> Option<i64> {
    let bytes = val.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let digits = if bytes[0] == b'-' {
        if bytes.len() == 1 {
            return None;
        }
        &bytes[1..]
    } else {
        bytes
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    val.parse::<i64>().ok().or_else(|| {
        if bytes[0] == b'-' {
            Some(i64::MIN)
        } else {
            Some(i64::MAX)
        }
    })
}
