//! Trust-proxy configuration, compiled CIDR policy representation, and handle cache.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::ip::{expand_named_subnet, normalize_ip, Cidr, IpParseError};

/// Serializable trust-proxy policy configuration shared across native Rust and WASM (`postcard`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustProxyConfig {
    /// Ignore all forwarded headers (secure default).
    #[default]
    None,
    /// Trust all reverse proxy hops.
    All,
    /// Trust up to `n` rightmost reverse proxy hops (`0` is equivalent to `None`).
    Hops(usize),
    /// Trust hops matching any IP, CIDR range, or named subnet (`loopback`, `linklocal`, `uniquelocal`).
    /// Entries may also contain comma-separated lists.
    Ranges(Vec<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrieNode {
    /// Child node indices (`0` means absent, since node `0` is always the root).
    children: [u32; 2],
    /// `true` if a CIDR prefix terminates at this node.
    terminal: bool,
}

impl TrieNode {
    const EMPTY: Self = Self {
        children: [0, 0],
        terminal: false,
    };
}

/// Compact flat-vector IPv4 (≤32-bit) and IPv6 (≤128-bit) binary prefix trie
/// providing bounded constant-time CIDR membership checks regardless of CIDR list size.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrTrie {
    v4_nodes: Vec<TrieNode>,
    v6_nodes: Vec<TrieNode>,
}

impl CidrTrie {
    /// Creates an empty [`CidrTrie`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if neither IPv4 nor IPv6 prefixes have been inserted.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.v4_nodes.is_empty() && self.v6_nodes.is_empty()
    }

    /// Inserts a compiled [`Cidr`] prefix into the appropriate IPv4 or IPv6 trie.
    pub fn insert(&mut self, cidr: Cidr) {
        match cidr {
            Cidr::V4 { network, mask } => {
                let prefix_len = mask.count_ones() as u8;
                Self::insert_v4(&mut self.v4_nodes, network, prefix_len);
            }
            Cidr::V6 { network, mask } => {
                let prefix_len = mask.count_ones() as u8;
                Self::insert_v6(&mut self.v6_nodes, network, prefix_len);
            }
        }
    }

    fn insert_v4(nodes: &mut Vec<TrieNode>, network: u32, prefix_len: u8) {
        if nodes.is_empty() {
            nodes.push(TrieNode::EMPTY);
        }
        let mut cur = 0usize;
        for bit_idx in 0..prefix_len {
            if nodes[cur].terminal {
                // A broader prefix already covers this CIDR.
                return;
            }
            let bit = ((network >> (31 - bit_idx)) & 1) as usize;
            let next = nodes[cur].children[bit];
            if next == 0 {
                let new_idx = nodes.len() as u32;
                nodes.push(TrieNode::EMPTY);
                nodes[cur].children[bit] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        nodes[cur].terminal = true;
    }

    fn insert_v6(nodes: &mut Vec<TrieNode>, network: u128, prefix_len: u8) {
        if nodes.is_empty() {
            nodes.push(TrieNode::EMPTY);
        }
        let mut cur = 0usize;
        for bit_idx in 0..prefix_len {
            if nodes[cur].terminal {
                return;
            }
            let bit = ((network >> (127 - bit_idx)) & 1) as usize;
            let next = nodes[cur].children[bit];
            if next == 0 {
                let new_idx = nodes.len() as u32;
                nodes.push(TrieNode::EMPTY);
                nodes[cur].children[bit] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        nodes[cur].terminal = true;
    }

    /// Checks whether `ip` (after normalizing IPv4-mapped IPv6 addresses) matches any CIDR in this trie.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => Self::contains_v4(&self.v4_nodes, u32::from(v4)),
            IpAddr::V6(v6) => Self::contains_v6(&self.v6_nodes, u128::from(v6)),
        }
    }

    #[inline]
    fn contains_v4(nodes: &[TrieNode], addr: u32) -> bool {
        if nodes.is_empty() {
            return false;
        }
        let mut cur = 0usize;
        if nodes[cur].terminal {
            return true;
        }
        for bit_idx in 0..32u8 {
            let bit = ((addr >> (31 - bit_idx)) & 1) as usize;
            let next = nodes[cur].children[bit] as usize;
            if next == 0 {
                return false;
            }
            cur = next;
            if nodes[cur].terminal {
                return true;
            }
        }
        false
    }

    #[inline]
    fn contains_v6(nodes: &[TrieNode], addr: u128) -> bool {
        if nodes.is_empty() {
            return false;
        }
        let mut cur = 0usize;
        if nodes[cur].terminal {
            return true;
        }
        for bit_idx in 0..128u8 {
            let bit = ((addr >> (127 - bit_idx)) & 1) as usize;
            let next = nodes[cur].children[bit] as usize;
            if next == 0 {
                return false;
            }
            cur = next;
            if nodes[cur].terminal {
                return true;
            }
        }
        false
    }
}

/// Pre-compiled trust-proxy policy for fast per-request evaluation without re-parsing CIDRs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CompiledTrustProxy {
    #[default]
    None,
    All,
    Hops(usize),
    Cidrs(CidrTrie),
}

impl CompiledTrustProxy {
    /// Compile a [`TrustProxyConfig`] into an immutable, fast-matching policy.
    pub fn compile(config: &TrustProxyConfig) -> Result<Self, IpParseError> {
        match config {
            TrustProxyConfig::None => Ok(Self::None),
            TrustProxyConfig::All => Ok(Self::All),
            TrustProxyConfig::Hops(0) => Ok(Self::None),
            TrustProxyConfig::Hops(n) => Ok(Self::Hops(*n)),
            TrustProxyConfig::Ranges(entries) => {
                let mut trie = CidrTrie::new();
                for entry in entries {
                    for token in entry.split(',') {
                        let token = token.trim();
                        if token.is_empty() {
                            continue;
                        }
                        if let Some(preset) = expand_named_subnet(token) {
                            for &cidr in preset {
                                trie.insert(cidr);
                            }
                        } else {
                            trie.insert(Cidr::parse(token)?);
                        }
                    }
                }
                if trie.is_empty() {
                    Ok(Self::None)
                } else {
                    Ok(Self::Cidrs(trie))
                }
            }
        }
    }

    /// Returns `true` if this policy disables forwarded-header trust completely.
    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Returns `true` if the hop at `hop_index` (0 = direct peer) with normalized `ip` is trusted.
    #[inline]
    pub fn is_trusted(&self, ip: IpAddr, hop_index: usize) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Hops(n) => hop_index < *n,
            Self::Cidrs(trie) => trie.contains(ip),
        }
    }
}

/// Handle-indexed cache of compiled [`CompiledTrustProxy`] policies for WASM callers.
///
/// Handle `0` is permanently reserved for [`CompiledTrustProxy::None`].
#[derive(Debug)]
pub struct PolicyStore {
    next_id: u32,
    policies: HashMap<u32, CompiledTrustProxy>,
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyStore {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            policies: HashMap::new(),
        }
    }

    /// Compile and store a policy, returning its handle (`0` for `None`).
    pub fn insert(&mut self, config: &TrustProxyConfig) -> Result<u32, IpParseError> {
        let compiled = CompiledTrustProxy::compile(config)?;
        if compiled.is_none() {
            return Ok(0);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        while self.next_id == 0 || self.policies.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        self.policies.insert(id, compiled);
        Ok(id)
    }

    /// Look up a compiled policy by handle (`0` always returns `CompiledTrustProxy::None`).
    #[inline]
    pub fn get(&self, handle: u32) -> Option<&CompiledTrustProxy> {
        static NONE_POLICY: CompiledTrustProxy = CompiledTrustProxy::None;
        if handle == 0 {
            Some(&NONE_POLICY)
        } else {
            self.policies.get(&handle)
        }
    }

    /// Remove a previously allocated policy handle (`0` is a no-op).
    pub fn remove(&mut self, handle: u32) -> bool {
        if handle == 0 {
            return false;
        }
        self.policies.remove(&handle).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn cidr_trie_matches_slash_zero_v4_and_v6() {
        let mut v4_all = CidrTrie::new();
        v4_all.insert(Cidr::parse("0.0.0.0/0").unwrap());
        assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))));
        assert!(v4_all.contains(IpAddr::V6("::ffff:198.51.100.1".parse().unwrap())));
        assert!(!v4_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let mut v6_all = CidrTrie::new();
        v6_all.insert(Cidr::parse("::/0").unwrap());
        assert!(v6_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(v6_all.contains(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(!v6_all.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    }

    #[test]
    fn cidr_trie_matches_host_routes_slash_32_and_128() {
        let mut trie = CidrTrie::new();
        trie.insert(Cidr::parse("192.0.2.42/32").unwrap());
        trie.insert(Cidr::parse("2001:db8::dead:beef/128").unwrap());

        assert!(trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
        assert!(!trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 43))));
        assert!(!trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 41))));
        assert!(trie.contains(IpAddr::V6("2001:db8::dead:beef".parse().unwrap())));
        assert!(!trie.contains(IpAddr::V6("2001:db8::dead:beee".parse().unwrap())));
    }

    #[test]
    fn cidr_trie_overlapping_prefixes_parity_both_orders() {
        let specs = [
            "10.0.0.0/8",
            "10.20.30.0/24",
            "10.20.30.40/32",
            "172.16.0.0/12",
            "192.168.1.128/25",
            "fc00::/7",
            "fd12:3456:789a::/48",
            "fd12:3456:789a::1/128",
            "2001:db8::/32",
        ];
        let cidrs: Vec<Cidr> = specs.iter().map(|s| Cidr::parse(s).unwrap()).collect();

        let mut forward = CidrTrie::new();
        for &c in &cidrs {
            forward.insert(c);
        }
        let mut reverse = CidrTrie::new();
        for &c in cidrs.iter().rev() {
            reverse.insert(c);
        }

        let probes: Vec<IpAddr> = [
            "10.0.0.1",
            "10.20.30.40",
            "10.20.30.41",
            "10.255.255.255",
            "11.0.0.1",
            "172.15.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "172.32.0.1",
            "192.168.1.127",
            "192.168.1.128",
            "192.168.1.255",
            "::ffff:10.20.30.40",
            "::ffff:192.168.1.200",
            "::ffff:192.168.1.1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fd12:3456:789a::2",
            "fe00::1",
            "2001:db8:ffff::1",
            "2001:db9::1",
        ]
        .iter()
        .map(|s| s.parse::<IpAddr>().unwrap())
        .collect();

        for ip in probes {
            let expected = cidrs.iter().any(|c| c.contains(ip));
            assert_eq!(forward.contains(ip), expected, "forward mismatch for {ip}");
            assert_eq!(reverse.contains(ip), expected, "reverse mismatch for {ip}");
        }
    }
}
