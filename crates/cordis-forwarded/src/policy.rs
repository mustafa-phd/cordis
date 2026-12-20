//! Trust-proxy configuration, compiled CIDR policy representation, and handle cache.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ip::{expand_named_subnet, Cidr, IpParseError};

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

/// Pre-compiled trust-proxy policy for fast per-request evaluation without re-parsing CIDRs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CompiledTrustProxy {
    #[default]
    None,
    All,
    Hops(usize),
    Cidrs(Vec<Cidr>),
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
                let mut cidrs = Vec::with_capacity(entries.len());
                for entry in entries {
                    for token in entry.split(',') {
                        let token = token.trim();
                        if token.is_empty() {
                            continue;
                        }
                        if let Some(preset) = expand_named_subnet(token) {
                            cidrs.extend_from_slice(preset);
                        } else {
                            cidrs.push(Cidr::parse(token)?);
                        }
                    }
                }
                if cidrs.is_empty() {
                    Ok(Self::None)
                } else {
                    Ok(Self::Cidrs(cidrs))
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
            Self::Cidrs(cidrs) => cidrs.iter().any(|cidr| cidr.contains(ip)),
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
