use super::{
    SameSite, StoredCookie, default_cookie_path, domain_matches, has_valid_cookie_prefix,
    is_ip_literal, is_valid_cookie_name, is_valid_cookie_path, is_valid_cookie_value,
};

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t')
}

fn parse_cookie_expires(raw: &str) -> Option<i64> {
    let t = trim_ows(raw);
    if t.is_empty() {
        return None;
    }
    if let Some(secs) = crate::http_util::parse_http_date(t) {
        return Some(secs);
    }
    let (wk, after_comma) = t.split_once(',')?;
    let (date_part, rest) = after_comma.trim_start().split_once(' ')?;
    let mut dmy = date_part.split('-');
    let (d, m, y) = (dmy.next()?, dmy.next()?, dmy.next()?);
    if dmy.next().is_some() || y.len() != 4 {
        return None;
    }
    crate::http_util::parse_http_date(&format!("{wk}, {d} {m} {y} {rest}"))
}

fn parse_max_age(val: &str) -> Option<i64> {
    let b = val.as_bytes();
    let digits = b.strip_prefix(b"-").unwrap_or(b);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    val.parse::<i64>()
        .ok()
        .or_else(|| Some(if b[0] == b'-' { i64::MIN } else { i64::MAX }))
}

pub fn parse_set_cookie(
    header: &str,
    req_host: &str,
    req_path: &str,
    now_unix_secs: i64,
) -> Option<StoredCookie> {
    parse_set_cookie_for_origin(header, req_host, req_path, now_unix_secs, true)
}

pub(super) fn parse_set_cookie_for_origin(
    header: &str,
    req_host: &str,
    req_path: &str,
    now_unix_secs: i64,
    is_secure_origin: bool,
) -> Option<StoredCookie> {
    let mut segments = header.split(';');
    let (raw_name, raw_value) = segments.next()?.split_once('=')?;
    let (name, value) = (trim_ows(raw_name), trim_ows(raw_value));
    if !is_valid_cookie_name(name) || !is_valid_cookie_value(value) {
        return None;
    }
    let (mut domain_attr, mut path_attr, mut max_age, mut expires) = (None, None, None, None);
    let (mut secure, mut http_only, mut same_site) = (false, false, None);

    for raw_attr in segments {
        let attr = trim_ows(raw_attr);
        if attr.is_empty() {
            continue;
        }
        let (k, v) = attr
            .split_once('=')
            .map_or((attr, ""), |(k, v)| (trim_ows(k), trim_ows(v)));
        if k.eq_ignore_ascii_case("max-age") {
            if let Some(d) = parse_max_age(v) {
                max_age = Some(d);
            }
        } else if k.eq_ignore_ascii_case("expires") {
            if let Some(ts) = parse_cookie_expires(v) {
                expires = Some(ts);
            }
        } else if k.eq_ignore_ascii_case("domain") {
            let s = v.strip_prefix('.').unwrap_or(v);
            let s = s.strip_suffix('.').unwrap_or(s);
            if !s.is_empty() {
                domain_attr = Some(s.to_ascii_lowercase());
            }
        } else if k.eq_ignore_ascii_case("path") {
            if is_valid_cookie_path(v) {
                path_attr = Some(v.to_owned());
            }
        } else if k.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if k.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if k.eq_ignore_ascii_case("samesite") {
            if v.eq_ignore_ascii_case("strict") {
                same_site = Some(SameSite::Strict);
            } else if v.eq_ignore_ascii_case("lax") {
                same_site = Some(SameSite::Lax);
            } else if v.eq_ignore_ascii_case("none") {
                same_site = Some(SameSite::None);
            }
        }
    }

    let (domain, host_only) = match domain_attr {
        Some(dom) => {
            if is_ip_literal(&dom) || !dom.contains('.') || !domain_matches(req_host, &dom) {
                return None;
            }
            (dom, false)
        }
        None => (req_host.to_owned(), true),
    };
    if secure && !is_secure_origin {
        return None;
    }
    let path = path_attr.unwrap_or_else(|| default_cookie_path(req_path));
    if !has_valid_cookie_prefix(name, is_secure_origin, secure, host_only, &path) {
        return None;
    }
    let expires_at_unix_secs = match max_age {
        Some(d) if d <= 0 => Some(i64::MIN),
        Some(d) => Some(now_unix_secs.saturating_add(d)),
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
