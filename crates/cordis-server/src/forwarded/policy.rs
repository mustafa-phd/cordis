//! Trust-proxy configuration and compiled CIDR policy representation.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::ip::{Cidr, IpParseError, expand_named_subnet, normalize_ip};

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

/// Prefix-length bucketed IPv4/IPv6 CIDR matcher providing O(distinct prefix lengths)
/// membership checks with `/0` fast paths and single-normalization lookups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrTrie {
    v4_any: bool,
    /// Sorted by `mask` descending: `(mask, set of masked network prefixes)`.
    v4_buckets: Vec<(u32, HashSet<u32>)>,
    v6_any: bool,
    /// Sorted by `mask` descending: `(mask, set of masked network prefixes)`.
    v6_buckets: Vec<(u128, HashSet<u128>)>,
}

impl CidrTrie {
    /// Creates an empty [`CidrTrie`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if neither IPv4 nor IPv6 prefixes have been inserted.
    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.v4_any && self.v4_buckets.is_empty() && !self.v6_any && self.v6_buckets.is_empty()
    }

    #[doc(hidden)]
    pub fn v4_bucket_count(&self) -> usize {
        self.v4_buckets.len()
    }

    #[doc(hidden)]
    pub fn is_v4_any(&self) -> bool {
        self.v4_any
    }

    /// Inserts a compiled [`Cidr`] prefix into the appropriate IPv4 or IPv6 prefix bucket.
    pub fn insert(&mut self, cidr: Cidr) {
        match cidr {
            Cidr::V4 { network, mask } => {
                if self.v4_any {
                    return;
                }
                if mask == 0 {
                    self.v4_any = true;
                    self.v4_buckets.clear();
                    return;
                }
                match self.v4_buckets.binary_search_by(|(m, _)| mask.cmp(m)) {
                    Ok(idx) => {
                        self.v4_buckets[idx].1.insert(network & mask);
                    }
                    Err(idx) => {
                        let mut set = HashSet::new();
                        set.insert(network & mask);
                        self.v4_buckets.insert(idx, (mask, set));
                    }
                }
            }
            Cidr::V6 { network, mask } => {
                if self.v6_any {
                    return;
                }
                if mask == 0 {
                    self.v6_any = true;
                    self.v6_buckets.clear();
                    return;
                }
                match self.v6_buckets.binary_search_by(|(m, _)| mask.cmp(m)) {
                    Ok(idx) => {
                        self.v6_buckets[idx].1.insert(network & mask);
                    }
                    Err(idx) => {
                        let mut set = HashSet::new();
                        set.insert(network & mask);
                        self.v6_buckets.insert(idx, (mask, set));
                    }
                }
            }
        }
    }

    /// Checks whether `ip` (after normalizing IPv4-mapped IPv6 addresses) matches any CIDR in this matcher.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                if self.v4_any {
                    return true;
                }
                if self.v4_buckets.is_empty() {
                    return false;
                }
                let addr = u32::from(v4);
                self.v4_buckets
                    .iter()
                    .any(|(mask, set)| set.contains(&(addr & *mask)))
            }
            IpAddr::V6(v6) => {
                if self.v6_any {
                    return true;
                }
                if self.v6_buckets.is_empty() {
                    return false;
                }
                let addr = u128::from(v6);
                self.v6_buckets
                    .iter()
                    .any(|(mask, set)| set.contains(&(addr & *mask)))
            }
        }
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
