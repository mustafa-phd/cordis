use crate::error::WasmHostError;
use std::collections::HashMap;
use url::Url;

/// Formats a consistent, actionable capability denial message naming the plugin,
/// denied target, and exact manifest field to update (`inject`, `allowed_events`,
/// `fs_root`, `allowed_outbound_hosts`, `allowed_env`, `allowed_kv_stores`,
/// `allowed_variables`).
pub fn format_capability_denial(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    manifest_field: &str,
) -> String {
    match plugin_name.filter(|s| !s.trim().is_empty()) {
        Some(name) => format!(
            "capability denied for plugin \"{name}\": {target_kind} \"{target}\" is not permitted (add to manifest `{manifest_field}`)"
        ),
        None => format!(
            "capability denied: {target_kind} \"{target}\" is not permitted (add to manifest `{manifest_field}`)"
        ),
    }
}

type SchemePortRule = (Option<String>, Option<u16>);

#[derive(Debug, Default, Clone)]
struct SuffixTrieNode {
    children: HashMap<String, SuffixTrieNode>,
    rules: Vec<SchemePortRule>,
}

/// Zero-regex, O(1) exact + O(label count) reverse-label suffix-trie matcher compiled
/// from a plugin manifest's `allowed_outbound_hosts` declarations.
#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
    exact: HashMap<String, Vec<SchemePortRule>>,
    wildcard_root: SuffixTrieNode,
    rule_count: usize,
}

impl OutboundHostMatcher {
    /// Creates an empty deny-all [`OutboundHostMatcher`].
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles a set of manifest `allowed_outbound_hosts` entries into an O(1) exact
    /// lookup table and a zero-regex reverse-label suffix trie.
    ///
    /// Supported pattern forms:
    /// - `"https://api.example.com"` (scheme `https`, host `api.example.com`, default port `443`)
    /// - `"https://api.example.com:8443"` (scheme `https`, host `api.example.com`, port `8443`)
    /// - `"api.example.com"` (any HTTP(S) scheme, any port)
    /// - `"api.example.com:8080"` (any HTTP(S) scheme, port `8080`)
    /// - `"*.example.com"`, `"https://*.example.com"`, `"https://*.example.com:8443"`
    pub fn compile<'a, I>(patterns: I) -> Result<Self, WasmHostError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut matcher = Self::default();
        for raw in patterns {
            matcher.insert_pattern(raw)?;
        }
        Ok(matcher)
    }

    fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: must be non-empty without whitespace"
            )));
        }

        let (scheme, rest) = if let Some((s, after)) = trimmed.split_once("://") {
            let lower = s.to_ascii_lowercase();
            if lower != "http" && lower != "https" {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts pattern {raw:?}: unsupported scheme {s:?}"
                )));
            }
            (Some(lower), after)
        } else {
            (None, trimmed)
        };

        // Strip optional trailing slash if no path is present; reject non-root paths.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains('/') || authority.contains('?') || authority.contains('#') {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: must contain only scheme, host, and optional port"
            )));
        }
        if authority.contains('@') {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: userinfo is not allowed"
            )));
        }

        let (host_part, explicit_port) = split_host_and_port(authority, raw)?;
        let port = match (explicit_port, scheme.as_deref()) {
            (Some(p), _) => Some(p),
            (None, Some("http")) => Some(80),
            (None, Some("https")) => Some(443),
            (None, _) => None,
        };

        let host_lower = host_part.trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: host cannot be empty"
            )));
        }

        if let Some(suffix) = host_lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}"
                )));
            }
            let labels: Vec<&str> = suffix.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label"
                )));
            }
            let mut node = &mut self.wildcard_root;
            for label in labels.into_iter().rev() {
                node = node.children.entry(label.to_owned()).or_default();
            }
            node.rules.push((scheme, port));
        } else {
            if host_lower.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts pattern {raw:?}: wildcard only allowed as leading '*.'"
                )));
            }
            self.exact
                .entry(host_lower)
                .or_default()
                .push((scheme, port));
        }
        self.rule_count += 1;
        Ok(())
    }

    /// Returns `true` if no outbound hosts are permitted.
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    /// Returns `true` if `url` matches an exact or wildcard outbound host rule.
    pub fn is_allowed(&self, url: &Url) -> bool {
        if self.rule_count == 0 {
            return false;
        }
        let scheme = url.scheme();
        let Some(raw_host) = url.host_str() else {
            return false;
        };
        let trimmed = raw_host.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let host_cow: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let host = host_cow.as_ref();
        let port = url.port_or_known_default();

        if let Some(rules) = self.exact.get(host)
            && rules
                .iter()
                .any(|(rs, rp)| rule_matches(rs.as_deref(), *rp, scheme, port))
        {
            return true;
        }

        if self.wildcard_root.children.is_empty() {
            return false;
        }

        // Reverse-label suffix trie walk: a wildcard `*.example.com` matches at least one
        // subdomain label (so we stop before the leftmost label using `peekable()`).
        let mut node = &self.wildcard_root;
        let mut labels = host.rsplit('.').peekable();
        while let Some(label) = labels.next() {
            if labels.peek().is_none() {
                break;
            }
            let Some(next) = node.children.get(label) else {
                break;
            };
            node = next;
            if node
                .rules
                .iter()
                .any(|(rs, rp)| rule_matches(rs.as_deref(), *rp, scheme, port))
            {
                return true;
            }
        }
        false
    }
}

fn rule_matches(
    rule_scheme: Option<&str>,
    rule_port: Option<u16>,
    scheme: &str,
    port: Option<u16>,
) -> bool {
    if let Some(rs) = rule_scheme
        && rs != scheme
    {
        return false;
    }
    if let Some(rp) = rule_port
        && Some(rp) != port
    {
        return false;
    }
    true
}

fn split_host_and_port<'a>(
    authority: &'a str,
    raw: &str,
) -> Result<(&'a str, Option<u16>), WasmHostError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_bracket.split_once(']') else {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid IPv6 host in allowed_outbound_hosts pattern {raw:?}"
            )));
        };
        if rest.is_empty() {
            return Ok((&authority[..ipv6.len() + 2], None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid port syntax in allowed_outbound_hosts pattern {raw:?}"
            )));
        };
        let port = port_str.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {port_str:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        return Ok((&authority[..ipv6.len() + 2], Some(port)));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {port_str:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        Ok((host, Some(port)))
    } else {
        Ok((authority, None))
    }
}
