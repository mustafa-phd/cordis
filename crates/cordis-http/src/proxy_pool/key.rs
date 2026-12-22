use std::borrow::{Borrow, Cow};
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use url::Url;

use crate::config::{HttpProxyScope, ProxyDescriptor, SocksDnsMode, SocksVersion};

/// Structured registration scope key used inside [`ProxyKey`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyScopeKey {
    pub registration_id: u64,
    pub scheme: String,
}

impl From<&HttpProxyScope> for ProxyScopeKey {
    fn from(scope: &HttpProxyScope) -> Self {
        Self {
            registration_id: scope.registration_id,
            scheme: scope.scheme.clone(),
        }
    }
}

/// Collision-free structured lookup key for a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
///
/// Preserves exact key semantics without string formatting:
/// - HTTP proxy URLs are normalized via `Url::parse` (skipping parsing when already canonical).
/// - SOCKS hostnames are compared ASCII case-insensitively while distinguishing `None` vs
///   `Some("")` credentials and arbitrary delimiter characters.
/// - Custom descriptors preserve their `kind` and ordered `fields`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyKey {
    Http {
        scope: Option<ProxyScopeKey>,
        url: String,
    },
    Socks {
        scope: Option<ProxyScopeKey>,
        version: SocksVersion,
        host: String,
        port: u16,
        dns: SocksDnsMode,
        username: Option<String>,
        password: Option<String>,
        timeout: Option<u64>,
    },
    Custom {
        scope: Option<ProxyScopeKey>,
        kind: String,
        fields: BTreeMap<String, String>,
    },
}

impl ProxyKey {
    /// Builds a normalized [`ProxyKey`] from a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
    pub fn from_descriptor(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Self {
        let scope_key = scope.map(ProxyScopeKey::from);
        match proxy {
            ProxyDescriptor::Http { url } => Self::Http {
                scope: scope_key,
                url: normalize_http_url_cow(url).into_owned(),
            },
            ProxyDescriptor::Socks(socks) => Self::Socks {
                scope: scope_key,
                version: socks.version,
                host: socks.host.to_ascii_lowercase(),
                port: socks.port,
                dns: socks.dns,
                username: socks.username.clone(),
                password: socks.password.clone(),
                timeout: socks.timeout,
            },
            ProxyDescriptor::Custom { kind, fields } => Self::Custom {
                scope: scope_key,
                kind: kind.clone(),
                fields: fields.clone(),
            },
        }
    }
}

/// Fast zero-allocation check for whether an HTTP(S) proxy URL is already in canonical `url::Url`
/// string form (e.g. `http://127.0.0.1:8080/`, `https://user:pass@proxy.local:8443/`).
///
/// Conservative by design: returns `true` only when `Url::parse(url).map(|u| u.to_string())`
/// is guaranteed to return `url` unchanged; otherwise returns `false` and falls back to `Url::parse`.
#[doc(hidden)]
pub fn is_normalized_http_url(url: &str) -> bool {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return false;
    };

    let Some(authority) = rest.strip_suffix('/') else {
        return false;
    };
    if authority.is_empty() || authority.contains('/') {
        return false;
    }

    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };

    if let Some(ui) = userinfo {
        if ui.is_empty() || ui.ends_with(':') {
            return false;
        }
        let mut colon_count = 0u8;
        for b in ui.bytes() {
            match b {
                b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'=' => {}
                b':' => {
                    colon_count = colon_count.saturating_add(1);
                    if colon_count > 1 {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    if host_port.is_empty() || host_port.starts_with('[') {
        return false;
    }

    let host = match host_port.as_bytes().iter().position(|&b| b == b':') {
        Some(colon) => {
            let h = &host_port[..colon];
            let p = &host_port.as_bytes()[colon + 1..];
            if p.is_empty() || p[0] == b'0' || p.len() > 5 {
                return false;
            }
            let mut port_num: u32 = 0;
            for &b in p {
                if !b.is_ascii_digit() {
                    return false;
                }
                port_num = port_num * 10 + (b - b'0') as u32;
            }
            if port_num > u16::MAX as u32 {
                return false;
            }
            if (!is_https && port_num == 80) || (is_https && port_num == 443) {
                return false;
            }
            h
        }
        None => host_port,
    };

    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes[0] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    let mut last_dot: Option<usize> = None;
    for (i, &b) in host_bytes.iter().enumerate() {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
            last_dot = Some(i);
        } else {
            prev_dot = false;
            if !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-') {
                return false;
            }
        }
    }

    // WHATWG URL normalizes numeric/hex last labels as IPv4 (e.g. `127.1` -> `127.0.0.1`,
    // `0177.0.0.1` -> `127.0.0.1`), so require canonical 4-octet decimal IPv4 if last label is numeric.
    let last_label = match last_dot {
        Some(pos) => &host_bytes[pos + 1..],
        None => host_bytes,
    };
    if !last_label.is_empty()
        && (last_label.iter().all(u8::is_ascii_digit)
            || (last_label.len() >= 2 && last_label[0] == b'0' && last_label[1] == b'x'))
    {
        let mut count = 0u8;
        let mut octet_len = 0u8;
        let mut octet_val = 0u16;
        let mut octet_leading_zero = false;
        for &b in host_bytes {
            if b == b'.' {
                if octet_len == 0 || octet_val > 255 {
                    return false;
                }
                count = count.saturating_add(1);
                if count >= 4 {
                    return false;
                }
                octet_len = 0;
                octet_val = 0;
                octet_leading_zero = false;
            } else if b.is_ascii_digit() {
                if octet_len == 0 {
                    octet_leading_zero = b == b'0';
                } else if octet_leading_zero || octet_len >= 3 {
                    return false;
                }
                octet_val = octet_val * 10 + (b - b'0') as u16;
                octet_len += 1;
            } else {
                return false;
            }
        }
        if octet_len == 0 || octet_val > 255 || count != 3 {
            return false;
        }
    }

    true
}

#[inline]
fn normalize_http_url_cow(url: &str) -> Cow<'_, str> {
    if is_normalized_http_url(url) {
        Cow::Borrowed(url)
    } else {
        match Url::parse(url) {
            Ok(parsed) => Cow::Owned(parsed.into()),
            Err(_) => Cow::Borrowed(url),
        }
    }
}

/// Borrowed lookup view of a [`ProxyKey`] used for zero-allocation `HashMap` lookups on hits.
pub(super) enum ProxyKeyRef<'a> {
    Http {
        scope: Option<(u64, &'a str)>,
        url: Cow<'a, str>,
    },
    Socks {
        scope: Option<(u64, &'a str)>,
        version: SocksVersion,
        host: &'a str,
        port: u16,
        dns: SocksDnsMode,
        username: Option<&'a str>,
        password: Option<&'a str>,
        timeout: Option<u64>,
    },
    Custom {
        scope: Option<(u64, &'a str)>,
        kind: &'a str,
        fields: &'a BTreeMap<String, String>,
    },
}

impl<'a> ProxyKeyRef<'a> {
    #[inline]
    pub(super) fn from_descriptor(
        proxy: &'a ProxyDescriptor,
        scope: Option<&'a HttpProxyScope>,
    ) -> Self {
        let scope_ref = scope.map(|s| (s.registration_id, s.scheme.as_str()));
        match proxy {
            ProxyDescriptor::Http { url } => Self::Http {
                scope: scope_ref,
                url: normalize_http_url_cow(url),
            },
            ProxyDescriptor::Socks(socks) => Self::Socks {
                scope: scope_ref,
                version: socks.version,
                host: socks.host.as_str(),
                port: socks.port,
                dns: socks.dns,
                username: socks.username.as_deref(),
                password: socks.password.as_deref(),
                timeout: socks.timeout,
            },
            ProxyDescriptor::Custom { kind, fields } => Self::Custom {
                scope: scope_ref,
                kind: kind.as_str(),
                fields,
            },
        }
    }

    #[inline]
    pub(super) fn from_owned(key: &'a ProxyKey) -> Self {
        match key {
            ProxyKey::Http { scope, url } => Self::Http {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                url: Cow::Borrowed(url.as_str()),
            },
            ProxyKey::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => Self::Socks {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                version: *version,
                host: host.as_str(),
                port: *port,
                dns: *dns,
                username: username.as_deref(),
                password: password.as_deref(),
                timeout: *timeout,
            },
            ProxyKey::Custom {
                scope,
                kind,
                fields,
            } => Self::Custom {
                scope: scope
                    .as_ref()
                    .map(|s| (s.registration_id, s.scheme.as_str())),
                kind: kind.as_str(),
                fields,
            },
        }
    }

    pub(super) fn into_owned(self) -> ProxyKey {
        match self {
            Self::Http { scope, url } => ProxyKey::Http {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                url: url.into_owned(),
            },
            Self::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => ProxyKey::Socks {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                version,
                host: host.to_ascii_lowercase(),
                port,
                dns,
                username: username.map(str::to_owned),
                password: password.map(str::to_owned),
                timeout,
            },
            Self::Custom {
                scope,
                kind,
                fields,
            } => ProxyKey::Custom {
                scope: scope.map(|(registration_id, scheme)| ProxyScopeKey {
                    registration_id,
                    scheme: scheme.to_owned(),
                }),
                kind: kind.to_owned(),
                fields: fields.clone(),
            },
        }
    }
}

impl PartialEq for ProxyKeyRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Http { scope: s1, url: u1 }, Self::Http { scope: s2, url: u2 }) => {
                s1 == s2 && u1.as_ref() == u2.as_ref()
            }
            (
                Self::Socks {
                    scope: s1,
                    version: v1,
                    host: h1,
                    port: p1,
                    dns: d1,
                    username: u1,
                    password: pw1,
                    timeout: t1,
                },
                Self::Socks {
                    scope: s2,
                    version: v2,
                    host: h2,
                    port: p2,
                    dns: d2,
                    username: u2,
                    password: pw2,
                    timeout: t2,
                },
            ) => {
                s1 == s2
                    && v1 == v2
                    && p1 == p2
                    && d1 == d2
                    && t1 == t2
                    && u1 == u2
                    && pw1 == pw2
                    && h1.eq_ignore_ascii_case(h2)
            }
            (
                Self::Custom {
                    scope: s1,
                    kind: k1,
                    fields: f1,
                },
                Self::Custom {
                    scope: s2,
                    kind: k2,
                    fields: f2,
                },
            ) => s1 == s2 && k1 == k2 && f1 == f2,
            _ => false,
        }
    }
}

impl Eq for ProxyKeyRef<'_> {}

impl Hash for ProxyKeyRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Http { scope, url } => {
                0u8.hash(state);
                scope.hash(state);
                url.as_ref().hash(state);
            }
            Self::Socks {
                scope,
                version,
                host,
                port,
                dns,
                username,
                password,
                timeout,
            } => {
                1u8.hash(state);
                scope.hash(state);
                version.hash(state);
                state.write_usize(host.len());
                for b in host.bytes() {
                    state.write_u8(b.to_ascii_lowercase());
                }
                port.hash(state);
                dns.hash(state);
                username.hash(state);
                password.hash(state);
                timeout.hash(state);
            }
            Self::Custom {
                scope,
                kind,
                fields,
            } => {
                2u8.hash(state);
                scope.hash(state);
                kind.hash(state);
                state.write_usize(fields.len());
                for (k, v) in *fields {
                    k.hash(state);
                    v.hash(state);
                }
            }
        }
    }
}

pub(super) struct ProxyKeyLookup<'a> {
    pub(super) proxy: ProxyKeyRef<'a>,
    pub(super) tls_digest: Option<[u8; 32]>,
}

impl<'a> ProxyKeyLookup<'a> {
    #[inline]
    pub(super) fn from_descriptor(
        proxy: &'a ProxyDescriptor,
        scope: Option<&'a HttpProxyScope>,
        tls_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            proxy: ProxyKeyRef::from_descriptor(proxy, scope),
            tls_digest,
        }
    }

    #[inline]
    pub(super) fn from_owned(key: &'a ProxyKey, tls_digest: Option<[u8; 32]>) -> Self {
        Self {
            proxy: ProxyKeyRef::from_owned(key),
            tls_digest,
        }
    }

    pub(super) fn into_owned(self) -> (ProxyKey, Option<[u8; 32]>) {
        (self.proxy.into_owned(), self.tls_digest)
    }
}

impl PartialEq for ProxyKeyLookup<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.tls_digest == other.tls_digest && self.proxy == other.proxy
    }
}

impl Eq for ProxyKeyLookup<'_> {}

impl Hash for ProxyKeyLookup<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.tls_digest.hash(state);
        self.proxy.hash(state);
    }
}

pub(super) trait KeyBorrow {
    fn key_ref(&self) -> ProxyKeyLookup<'_>;
}

impl KeyBorrow for ProxyKeyLookup<'_> {
    #[inline]
    fn key_ref(&self) -> ProxyKeyLookup<'_> {
        ProxyKeyLookup {
            proxy: match &self.proxy {
                ProxyKeyRef::Http { scope, url } => ProxyKeyRef::Http {
                    scope: *scope,
                    url: Cow::Borrowed(url.as_ref()),
                },
                ProxyKeyRef::Socks {
                    scope,
                    version,
                    host,
                    port,
                    dns,
                    username,
                    password,
                    timeout,
                } => ProxyKeyRef::Socks {
                    scope: *scope,
                    version: *version,
                    host,
                    port: *port,
                    dns: *dns,
                    username: *username,
                    password: *password,
                    timeout: *timeout,
                },
                ProxyKeyRef::Custom {
                    scope,
                    kind,
                    fields,
                } => ProxyKeyRef::Custom {
                    scope: *scope,
                    kind,
                    fields,
                },
            },
            tls_digest: self.tls_digest,
        }
    }
}

/// Owned `HashMap` key wrapper whose `Hash`/`Eq` match `dyn KeyBorrow` via `ProxyKeyLookup`.
#[derive(Debug, Clone)]
pub(super) struct IndexKey {
    pub(super) proxy: ProxyKey,
    pub(super) tls_digest: Option<[u8; 32]>,
}

impl KeyBorrow for IndexKey {
    #[inline]
    fn key_ref(&self) -> ProxyKeyLookup<'_> {
        ProxyKeyLookup::from_owned(&self.proxy, self.tls_digest)
    }
}

impl PartialEq for IndexKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_ref() == other.key_ref()
    }
}

impl Eq for IndexKey {}

impl Hash for IndexKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl PartialEq for dyn KeyBorrow + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_ref() == other.key_ref()
    }
}

impl Eq for dyn KeyBorrow + '_ {}

impl Hash for dyn KeyBorrow + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl<'a> Borrow<dyn KeyBorrow + 'a> for IndexKey {
    #[inline]
    fn borrow(&self) -> &(dyn KeyBorrow + 'a) {
        self
    }
}

/// Computes a collision-free cache key for a [`ProxyDescriptor`] and optional [`HttpProxyScope`].
///
/// Mirrors `getProxyCacheKey()` in `packages/http/src/transport.ts:82-96`:
/// - HTTP proxy URLs are normalized via `Url::parse` (case-insensitive scheme/host, trailing slash).
/// - SOCKS descriptors use length-prefixed host/username/password fields so delimiters (`|`, `:`, `\n`, `-`)
///   and `None` vs `Some("")` never collide, and hostnames are compared case-insensitively.
pub fn proxy_cache_key(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> String {
    let prefix = match scope {
        Some(s) => format!("{}:{}:", s.registration_id, s.scheme),
        None => String::new(),
    };

    match proxy {
        ProxyDescriptor::Http { url } => {
            let normalized = normalize_http_url_cow(url);
            format!("{prefix}http:{normalized}")
        }
        ProxyDescriptor::Socks(socks) => {
            let host = socks.host.to_ascii_lowercase();
            let ver = match socks.version {
                SocksVersion::V4 => 4,
                SocksVersion::V5 => 5,
            };
            let dns = match socks.dns {
                SocksDnsMode::Local => "local",
                SocksDnsMode::Remote => "remote",
            };
            let u = match &socks.username {
                None => "-".to_owned(),
                Some(s) => format!("{}:{s}", s.len()),
            };
            let p = match &socks.password {
                None => "-".to_owned(),
                Some(s) => format!("{}:{s}", s.len()),
            };
            let t = match socks.timeout {
                None => "-".to_owned(),
                Some(ms) => ms.to_string(),
            };
            format!(
                "{prefix}socks:{ver}|{}:{host}|{}|{dns}|{u}|{p}|{t}",
                host.len(),
                socks.port
            )
        }
        ProxyDescriptor::Custom { kind, fields } => {
            let mut key = format!("{prefix}custom:{}:{kind}", kind.len());
            for (k, v) in fields {
                key.push_str(&format!("|{}:{k}={}:{v}", k.len(), v.len()));
            }
            key
        }
    }
}
