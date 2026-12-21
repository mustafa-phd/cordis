//! Filesystem intercept policies, operation permissions, and zero-regex segment prefix trie evaluation.

use std::collections::HashMap;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use cordis_core::is_scheme_only as is_scheme_prefix;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{FsError, FsErrorCode, FsResult};
use crate::path::{assert_location, is_hierarchical};

/// Bitflag set of permitted virtual filesystem operation categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FsPermissionSet(u8);

impl FsPermissionSet {
    /// No permissions granted.
    pub const NONE: Self = Self(0);
    /// Read-class operations (`read`, `stat`, `exists`, `readdir`, `readlink`, `realpath`, read `access`).
    pub const READ: Self = Self(1 << 0);
    /// Write-class operations (`write`, `remove`, `mkdir`, `symlink`, `rename`, write `access`, copy destination).
    pub const WRITE: Self = Self(1 << 1);
    /// Watch-class operations (`watch`).
    pub const WATCH: Self = Self(1 << 2);
    /// Read and watch permissions combined.
    pub const READ_WATCH: Self = Self(Self::READ.0 | Self::WATCH.0);
    /// All filesystem permissions (`READ | WRITE | WATCH`).
    pub const ALL: Self = Self(Self::READ.0 | Self::WRITE.0 | Self::WATCH.0);

    /// Returns an empty permission set.
    #[inline]
    pub const fn empty() -> Self {
        Self::NONE
    }

    /// Returns a permission set containing all operations.
    #[inline]
    pub const fn all() -> Self {
        Self::ALL
    }

    /// Returns `true` if no permissions are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if `self` contains every permission in `other`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` and `other` share at least one permission.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the union of `self` and `other`.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the intersection of `self` and `other`.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns the raw bit representation.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Constructs a permission set from raw bits, ignoring unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }
}

impl BitOr for FsPermissionSet {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for FsPermissionSet {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for FsPermissionSet {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for FsPermissionSet {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// A single location prefix rule granting a set of [`FsPermissionSet`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsInterceptRule {
    /// Location prefix: `""` (catch-all), `"<scheme>:"`, or a hierarchical/opaque URL prefix.
    pub prefix: String,
    /// Operations permitted under `prefix`.
    pub permissions: FsPermissionSet,
}

impl FsInterceptRule {
    /// Creates a new intercept rule for `prefix` and `permissions`.
    pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
        Self {
            prefix: prefix.into(),
            permissions,
        }
    }
}

/// Declarative filesystem intercept metadata attached via `ctx.intercept::<Fs>(...)`
/// or [`crate::Fs::with_intercept`].
///
/// [`FsIntercept::default()`] is unrestricted (passes through all operations) so contexts
/// without explicit filesystem intercepts incur zero overhead.
///
/// Nested intercepts combine via [`FsIntercept::intersect`], strictly narrowing permissions
/// and allowed prefixes so a child context can never widen parent access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsIntercept {
    /// `None` means unrestricted; `Some(rules)` restricts access to the union of `rules`
    /// (an empty `Some(vec![])` denies all operations).
    rules: Option<Vec<FsInterceptRule>>,
    /// Optional view-level base URL override for relative path resolution.
    base_url: Option<Url>,
}

impl FsIntercept {
    /// Returns an unrestricted intercept (equivalent to [`FsIntercept::default`]).
    pub fn unrestricted() -> Self {
        Self::default()
    }

    /// Returns a deny-all intercept blocking every filesystem operation.
    pub fn deny_all() -> Self {
        Self {
            rules: Some(Vec::new()),
            base_url: None,
        }
    }

    /// Creates a restricted intercept allowing `permissions` under `prefix`.
    pub fn allow(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
        Self {
            rules: Some(vec![FsInterceptRule::new(prefix, permissions)]),
            base_url: None,
        }
    }

    /// Creates a restricted intercept allowing `permissions` for an entire URL scheme
    /// (accepts either `"file"` or `"file:"`).
    pub fn allow_scheme(scheme: &str, permissions: FsPermissionSet) -> Self {
        let normalized = if scheme.ends_with(':') {
            scheme.to_ascii_lowercase()
        } else {
            format!("{}:", scheme.to_ascii_lowercase())
        };
        Self::allow(normalized, permissions)
    }

    /// Adds an additional allow rule to this intercept.
    ///
    /// If `self` was unrestricted, this transitions it into a restricted intercept
    /// containing only the added rule.
    pub fn with_rule(mut self, prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
        let rules = self.rules.get_or_insert_with(Vec::new);
        rules.push(FsInterceptRule::new(prefix, permissions));
        self
    }

    /// Adds a scheme-wide allow rule to this intercept (accepts `"file"` or `"file:"`).
    pub fn with_scheme(self, scheme: &str, permissions: FsPermissionSet) -> Self {
        let normalized = if scheme.ends_with(':') {
            scheme.to_ascii_lowercase()
        } else {
            format!("{}:", scheme.to_ascii_lowercase())
        };
        self.with_rule(normalized, permissions)
    }

    /// Sets an optional view-level base URL override for derived [`crate::Fs`] handles.
    pub fn with_base_url(mut self, base_url: Url) -> Self {
        self.base_url = Some(base_url);
        self
    }

    /// Returns `true` if this intercept imposes no access restrictions.
    pub fn is_unrestricted(&self) -> bool {
        self.rules.is_none()
    }

    /// Returns the configured allow rules, or `None` if unrestricted.
    pub fn rules(&self) -> Option<&[FsInterceptRule]> {
        self.rules.as_deref()
    }

    /// Returns the optional view-level base URL override.
    pub fn base_url(&self) -> Option<&Url> {
        self.base_url.as_ref()
    }

    /// Intersects `self` (outer/parent policy) with `other` (inner/child policy).
    ///
    /// An operation is permitted by the result if and only if it is permitted by both
    /// `self` and `other`. A child intercept can never widen parent permissions or prefixes.
    pub fn intersect(&self, other: &Self) -> Self {
        let base_url = other.base_url.clone().or_else(|| self.base_url.clone());
        let rules = match (&self.rules, &other.rules) {
            (None, None) => None,
            (None, Some(rhs)) => Some(rhs.clone()),
            (Some(lhs), None) => Some(lhs.clone()),
            (Some(lhs), Some(rhs)) => {
                let mut merged: Vec<FsInterceptRule> = Vec::new();
                for a in lhs {
                    for b in rhs {
                        let perms = a.permissions.intersection(b.permissions);
                        if perms.is_empty() {
                            continue;
                        }
                        if let Some(prefix) = intersect_raw_prefixes(&a.prefix, &b.prefix) {
                            if let Some(existing) = merged.iter_mut().find(|r| r.prefix == prefix) {
                                existing.permissions |= perms;
                            } else {
                                merged.push(FsInterceptRule {
                                    prefix,
                                    permissions: perms,
                                });
                            }
                        }
                    }
                }
                Some(merged)
            }
        };
        Self { rules, base_url }
    }
}

pub(crate) fn normalize_intercept_prefix(prefix: &str) -> FsResult<String> {
    if prefix.is_empty() {
        return Ok(String::new());
    }
    if is_scheme_prefix(prefix) {
        return Ok(prefix.to_ascii_lowercase());
    }
    let url = Url::parse(prefix).map_err(|err| {
        FsError::new(
            FsErrorCode::InvalidPath,
            None,
            format!("invalid intercept prefix {prefix:?}"),
        )
        .with_cause(err)
    })?;
    assert_location(&url)?;
    if is_hierarchical(&url) {
        let href = url.as_str();
        if href.ends_with('/') {
            Ok(href.to_owned())
        } else {
            Ok(format!("{href}/"))
        }
    } else {
        Ok(url.as_str().to_owned())
    }
}

fn prefix_contains(outer: &str, inner: &str) -> bool {
    if outer.is_empty() {
        return true;
    }
    if inner.is_empty() {
        return false;
    }
    if let Some(outer_scheme) = outer.strip_suffix(':') {
        if let Some(inner_scheme) = inner.strip_suffix(':') {
            return outer_scheme == inner_scheme;
        }
        return inner.split(':').next() == Some(outer_scheme);
    }
    if inner.ends_with(':') {
        return false;
    }
    let outer_body = outer.strip_suffix('/').unwrap_or(outer);
    let inner_body = inner.strip_suffix('/').unwrap_or(inner);
    inner_body == outer_body
        || (inner_body.len() > outer_body.len()
            && inner_body.starts_with(outer_body)
            && inner_body.as_bytes()[outer_body.len()] == b'/')
}

fn intersect_raw_prefixes(a: &str, b: &str) -> Option<String> {
    let norm_a = normalize_intercept_prefix(a).ok()?;
    let norm_b = normalize_intercept_prefix(b).ok()?;
    if prefix_contains(&norm_a, &norm_b) {
        Some(norm_b)
    } else if prefix_contains(&norm_b, &norm_a) {
        Some(norm_a)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
struct PolicyTrieNode {
    permissions: FsPermissionSet,
    children: HashMap<String, PolicyTrieNode>,
}

/// Compiled zero-regex segment prefix trie for O(1) scheme and O(depth) URL prefix policy checks.
#[derive(Debug, Clone)]
pub struct FsPolicy {
    intercept: FsIntercept,
    catch_all: FsPermissionSet,
    schemes: HashMap<String, FsPermissionSet>,
    url_tries: HashMap<String, PolicyTrieNode>,
}

impl FsPolicy {
    /// Compiles an [`FsIntercept`] into an [`FsPolicy`].
    ///
    /// Returns [`FsErrorCode::InvalidPath`] if any configured prefix is not a valid scheme or location URL.
    pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
        let mut catch_all = FsPermissionSet::NONE;
        let mut schemes: HashMap<String, FsPermissionSet> = HashMap::new();
        let mut url_tries: HashMap<String, PolicyTrieNode> = HashMap::new();
        let mut normalized_rules = Vec::new();

        if let Some(rules) = &intercept.rules {
            for rule in rules {
                let prefix = normalize_intercept_prefix(&rule.prefix)?;
                let perms = rule.permissions;
                if let Some(existing) = normalized_rules
                    .iter_mut()
                    .find(|r: &&mut FsInterceptRule| r.prefix == prefix)
                {
                    existing.permissions |= perms;
                } else {
                    normalized_rules.push(FsInterceptRule {
                        prefix: prefix.clone(),
                        permissions: perms,
                    });
                }

                if perms.is_empty() {
                    continue;
                }
                if prefix.is_empty() {
                    catch_all |= perms;
                    continue;
                }
                if let Some(scheme) = prefix.strip_suffix(':') {
                    *schemes.entry(scheme.to_owned()).or_default() |= perms;
                    continue;
                }
                let scheme = prefix.split(':').next().unwrap_or("");
                let body = prefix.strip_suffix('/').unwrap_or(&prefix);
                let mut node = url_tries.entry(scheme.to_owned()).or_default();
                for seg in body.split('/') {
                    node = node.children.entry(seg.to_owned()).or_default();
                }
                node.permissions |= perms;
            }
        } else {
            catch_all = FsPermissionSet::ALL;
        }

        let normalized_intercept = FsIntercept {
            rules: intercept.rules.as_ref().map(|_| normalized_rules),
            base_url: intercept.base_url,
        };

        Ok(Self {
            intercept: normalized_intercept,
            catch_all,
            schemes,
            url_tries,
        })
    }

    /// Returns the normalized [`FsIntercept`] from which this policy was compiled.
    pub fn intercept(&self) -> &FsIntercept {
        &self.intercept
    }

    /// Returns `true` if `required` permissions are permitted for `url`.
    ///
    /// Runs in O(1) for catch-all and scheme-level rules, and O(path depth) for URL prefix rules
    /// with zero heap allocations.
    pub fn permits(&self, url: &Url, required: FsPermissionSet) -> bool {
        if required.is_empty() {
            return true;
        }
        let mut granted = self.catch_all;
        if granted.contains(required) {
            return true;
        }
        let scheme = url.scheme();
        if let Some(&perms) = self.schemes.get(scheme) {
            granted |= perms;
            if granted.contains(required) {
                return true;
            }
        }
        if let Some(mut node) = self.url_tries.get(scheme) {
            for seg in url.as_str().split('/') {
                let Some(child) = node.children.get(seg) else {
                    break;
                };
                node = child;
                granted |= node.permissions;
                if granted.contains(required) {
                    return true;
                }
            }
        }
        granted.contains(required)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_set_bitflags_and_ops() {
        let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;
        assert!(rw.contains(FsPermissionSet::READ));
        assert!(rw.contains(FsPermissionSet::WRITE));
        assert!(!rw.contains(FsPermissionSet::WATCH));
        assert_eq!(rw & FsPermissionSet::READ_WATCH, FsPermissionSet::READ);
        assert!(FsPermissionSet::NONE.is_empty());
        assert_eq!(
            FsPermissionSet::from_bits_truncate(0xFF),
            FsPermissionSet::ALL
        );
    }

    #[test]
    fn prefix_trie_enforces_segment_boundaries_and_schemes() {
        let intercept = FsIntercept::allow("file:///workspace/public", FsPermissionSet::READ)
            .with_rule("file:///workspace/public/uploads/", FsPermissionSet::WRITE)
            .with_scheme("memory", FsPermissionSet::READ_WATCH);
        let policy = FsPolicy::compile(intercept).unwrap();

        let pub_file = Url::parse("file:///workspace/public/index.html").unwrap();
        let pub_dir = Url::parse("file:///workspace/public").unwrap();
        let sibling_file = Url::parse("file:///workspace/public2/index.html").unwrap();
        let upload_file = Url::parse("file:///workspace/public/uploads/a.bin").unwrap();
        let mem_file = Url::parse("memory:///data/item.json").unwrap();

        assert!(policy.permits(&pub_file, FsPermissionSet::READ));
        assert!(!policy.permits(&pub_file, FsPermissionSet::WRITE));
        assert!(policy.permits(&pub_dir, FsPermissionSet::READ));
        assert!(!policy.permits(&sibling_file, FsPermissionSet::READ));
        assert!(policy.permits(&upload_file, FsPermissionSet::READ));
        assert!(policy.permits(&upload_file, FsPermissionSet::WRITE));
        assert!(policy.permits(&upload_file, FsPermissionSet::READ | FsPermissionSet::WRITE));
        assert!(!policy.permits(&upload_file, FsPermissionSet::WATCH));
        assert!(policy.permits(&mem_file, FsPermissionSet::READ));
        assert!(policy.permits(&mem_file, FsPermissionSet::WATCH));
        assert!(!policy.permits(&mem_file, FsPermissionSet::WRITE));
    }

    #[test]
    fn nested_intersection_never_widens_parent() {
        let outer = FsIntercept::allow(
            "file:///workspace/",
            FsPermissionSet::READ | FsPermissionSet::WRITE,
        );
        let inner = FsIntercept::allow("file:///workspace/docs/", FsPermissionSet::READ)
            .with_rule("file:///etc/", FsPermissionSet::ALL)
            .with_scheme("memory", FsPermissionSet::ALL);

        let merged = outer.intersect(&inner);
        let policy = FsPolicy::compile(merged).unwrap();

        let doc = Url::parse("file:///workspace/docs/readme.md").unwrap();
        let root_file = Url::parse("file:///workspace/secret.txt").unwrap();
        let etc_file = Url::parse("file:///etc/hosts").unwrap();
        let mem_file = Url::parse("memory:///a.txt").unwrap();

        assert!(policy.permits(&doc, FsPermissionSet::READ));
        assert!(!policy.permits(&doc, FsPermissionSet::WRITE));
        assert!(!policy.permits(&root_file, FsPermissionSet::READ));
        assert!(!policy.permits(&etc_file, FsPermissionSet::READ));
        assert!(!policy.permits(&mem_file, FsPermissionSet::READ));

        // Reversed order (narrow outer, wide inner) also stays narrow.
        let reversed = inner.intersect(&outer);
        let rev_policy = FsPolicy::compile(reversed).unwrap();
        assert!(rev_policy.permits(&doc, FsPermissionSet::READ));
        assert!(!rev_policy.permits(&doc, FsPermissionSet::WRITE));
        assert!(!rev_policy.permits(&root_file, FsPermissionSet::READ));
        assert!(!rev_policy.permits(&etc_file, FsPermissionSet::READ));
    }

    #[test]
    fn invalid_prefix_rejected_on_compile() {
        let bad = FsIntercept::allow("not a valid url", FsPermissionSet::READ);
        let err = FsPolicy::compile(bad).unwrap_err();
        assert_eq!(err.code, FsErrorCode::InvalidPath);
    }
}
