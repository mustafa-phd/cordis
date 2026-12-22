pub mod intercept {
    use std::collections::HashMap;
    use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::error::{FsError, FsResult};
    use crate::path::{assert_location, is_hierarchical, is_scheme_only as is_scheme_prefix};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    pub struct FsPermissionSet(u8);

    impl FsPermissionSet {
        pub const NONE: Self = Self(0);
        pub const READ: Self = Self(1 << 0);
        pub const WRITE: Self = Self(1 << 1);
        pub const WATCH: Self = Self(1 << 2);
        pub const READ_WATCH: Self = Self(Self::READ.0 | Self::WATCH.0);
        pub const ALL: Self = Self(Self::READ.0 | Self::WRITE.0 | Self::WATCH.0);

        #[inline]
        pub const fn empty() -> Self {
            Self::NONE
        }
        #[inline]
        pub const fn all() -> Self {
            Self::ALL
        }
        #[inline]
        pub const fn is_empty(self) -> bool {
            self.0 == 0
        }
        #[inline]
        pub const fn contains(self, other: Self) -> bool {
            (self.0 & other.0) == other.0
        }
        #[inline]
        pub const fn intersects(self, other: Self) -> bool {
            (self.0 & other.0) != 0
        }
        #[inline]
        pub const fn union(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }
        #[inline]
        pub const fn intersection(self, other: Self) -> Self {
            Self(self.0 & other.0)
        }
        #[inline]
        pub const fn bits(self) -> u8 {
            self.0
        }
        #[inline]
        pub const fn from_bits_truncate(bits: u8) -> Self {
            Self(bits & Self::ALL.0)
        }
    }

    impl BitOr for FsPermissionSet {
        type Output = Self;
        #[inline]
        fn bitor(self, rhs: Self) -> Self {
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
        fn bitand(self, rhs: Self) -> Self {
            self.intersection(rhs)
        }
    }
    impl BitAndAssign for FsPermissionSet {
        #[inline]
        fn bitand_assign(&mut self, rhs: Self) {
            self.0 &= rhs.0;
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsInterceptRule {
        pub prefix: String,
        pub permissions: FsPermissionSet,
    }

    impl FsInterceptRule {
        pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
            Self {
                prefix: prefix.into(),
                permissions,
            }
        }
    }

    fn scheme_prefix(scheme: &str) -> String {
        if scheme.ends_with(':') {
            scheme.to_ascii_lowercase()
        } else {
            format!("{}:", scheme.to_ascii_lowercase())
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsIntercept {
        rules: Option<Vec<FsInterceptRule>>,
        base_url: Option<Url>,
    }

    impl FsIntercept {
        pub fn unrestricted() -> Self {
            Self::default()
        }
        pub fn deny_all() -> Self {
            Self {
                rules: Some(Vec::new()),
                base_url: None,
            }
        }
        pub fn allow(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
            Self {
                rules: Some(vec![FsInterceptRule::new(prefix, permissions)]),
                base_url: None,
            }
        }
        pub fn allow_scheme(scheme: &str, permissions: FsPermissionSet) -> Self {
            Self::allow(scheme_prefix(scheme), permissions)
        }
        pub fn with_rule(
            mut self,
            prefix: impl Into<String>,
            permissions: FsPermissionSet,
        ) -> Self {
            self.rules
                .get_or_insert_with(Vec::new)
                .push(FsInterceptRule::new(prefix, permissions));
            self
        }
        pub fn with_scheme(self, scheme: &str, permissions: FsPermissionSet) -> Self {
            self.with_rule(scheme_prefix(scheme), permissions)
        }
        pub fn with_base_url(mut self, base_url: Url) -> Self {
            self.base_url = Some(base_url);
            self
        }
        pub fn is_unrestricted(&self) -> bool {
            self.rules.is_none()
        }
        pub fn rules(&self) -> Option<&[FsInterceptRule]> {
            self.rules.as_deref()
        }
        pub fn base_url(&self) -> Option<&Url> {
            self.base_url.as_ref()
        }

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
                                if let Some(existing) =
                                    merged.iter_mut().find(|r| r.prefix == prefix)
                                {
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
            FsError::invalid_path(None, format!("invalid intercept prefix {prefix:?}"))
                .with_cause(err)
        })?;
        assert_location(&url)?;
        let href = url.as_str();
        if is_hierarchical(&url) && !href.ends_with('/') {
            Ok(format!("{href}/"))
        } else {
            Ok(href.to_owned())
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
            return inner.strip_suffix(':').map_or_else(
                || inner.split(':').next() == Some(outer_scheme),
                |s| s == outer_scheme,
            );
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

    #[derive(Debug, Clone)]
    pub struct FsPolicy {
        intercept: FsIntercept,
        catch_all: FsPermissionSet,
        schemes: HashMap<String, FsPermissionSet>,
        url_tries: HashMap<String, PolicyTrieNode>,
    }

    impl FsPolicy {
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
                    } else if let Some(scheme) = prefix.strip_suffix(':') {
                        *schemes.entry(scheme.to_owned()).or_default() |= perms;
                    } else {
                        let scheme = prefix.split(':').next().unwrap_or("");
                        let body = prefix.strip_suffix('/').unwrap_or(&prefix);
                        let mut node = url_tries.entry(scheme.to_owned()).or_default();
                        for seg in body.split('/') {
                            node = node.children.entry(seg.to_owned()).or_default();
                        }
                        node.permissions |= perms;
                    }
                }
            } else {
                catch_all = FsPermissionSet::ALL;
            }

            Ok(Self {
                intercept: FsIntercept {
                    rules: intercept.rules.as_ref().map(|_| normalized_rules),
                    base_url: intercept.base_url,
                },
                catch_all,
                schemes,
                url_tries,
            })
        }

        pub fn intercept(&self) -> &FsIntercept {
            &self.intercept
        }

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

        #[cfg(not(target_arch = "wasm32"))]
        pub(crate) fn confinement_root(&self, url: &Url, required: FsPermissionSet) -> Option<Url> {
            if required.is_empty()
                || url.scheme() != "file"
                || self.catch_all.contains(required)
                || self
                    .schemes
                    .get("file")
                    .is_some_and(|p| p.contains(required))
            {
                return None;
            }
            let mut granted = self.catch_all;
            if let Some(&perms) = self.schemes.get("file") {
                granted |= perms;
            }
            let mut node = self.url_tries.get("file")?;
            let href = url.as_str();
            let mut best_end: Option<usize> = None;
            let mut offset = 0usize;
            for seg in href.split('/') {
                let seg_end = offset + seg.len();
                let Some(child) = node.children.get(seg) else {
                    break;
                };
                node = child;
                let prev = granted;
                granted |= node.permissions;
                if granted.contains(required)
                    && (best_end.is_none()
                        || node.permissions.intersects(required)
                        || granted != prev)
                {
                    best_end = Some(seg_end);
                }
                offset = seg_end + 1;
            }
            Url::parse(&href[..best_end?]).ok()
        }
    }
}

pub mod watcher {
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    use cordis_core::lock::{read, write};
    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::error::FsError;
    use crate::filter::WatchFilter;
    use crate::intercept::{FsPermissionSet, FsPolicy};
    use crate::write::is_temporary_file;

    #[derive(Debug, Clone, Default)]
    pub struct WatchOptions {
        pub filter: Option<WatchFilter>,
        pub debounce_ms: Option<u64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum WatchEventKind {
        Create,
        Modify,
        Remove,
        Any,
        CreateDir,
        RemoveDir,
    }

    impl WatchEventKind {
        pub const fn is_dir(self) -> bool {
            matches!(self, Self::CreateDir | Self::RemoveDir)
        }
        pub const fn is_file(self) -> bool {
            !self.is_dir()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct WatchEvent {
        pub url: Url,
        pub kind: WatchEventKind,
    }

    impl WatchEvent {
        pub const fn is_dir(&self) -> bool {
            self.kind.is_dir()
        }
        pub const fn is_file(&self) -> bool {
            self.kind.is_file()
        }
    }

    pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
    pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
    pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
    pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
    pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;

    struct WatcherState {
        next_id: u64,
        change_hooks: HashMap<u64, ChangeListener>,
        event_hooks: HashMap<u64, EventListener>,
        ready_hooks: HashMap<u64, ReadyListener>,
        error_hooks: HashMap<u64, ErrorListener>,
        ready: bool,
        closed: bool,
        disposer: Option<WatchDisposer>,
        unregister: Option<WatchDisposer>,
    }

    pub struct Watcher {
        url: Url,
        options: WatchOptions,
        policy: Option<Arc<FsPolicy>>,
        state: RwLock<WatcherState>,
    }

    impl Watcher {
        pub fn new(url: Url, options: WatchOptions) -> Self {
            Self {
                url,
                options,
                policy: None,
                state: RwLock::new(WatcherState {
                    next_id: 1,
                    change_hooks: HashMap::new(),
                    event_hooks: HashMap::new(),
                    ready_hooks: HashMap::new(),
                    error_hooks: HashMap::new(),
                    ready: false,
                    closed: false,
                    disposer: None,
                    unregister: None,
                }),
            }
        }

        pub fn with_policy(mut self, policy: Option<Arc<FsPolicy>>) -> Self {
            self.policy = policy;
            self
        }
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn options(&self) -> &WatchOptions {
            &self.options
        }
        pub fn policy(&self) -> Option<&Arc<FsPolicy>> {
            self.policy.as_ref()
        }

        #[doc(hidden)]
        pub fn set_disposer(&self, disposer: Option<WatchDisposer>) -> Option<WatchDisposer> {
            let mut state = write(&self.state);
            if state.closed {
                return disposer;
            }
            std::mem::replace(&mut state.disposer, disposer)
        }

        pub(crate) fn set_unregister(
            &self,
            unregister: Option<WatchDisposer>,
        ) -> Option<WatchDisposer> {
            let mut state = write(&self.state);
            if state.closed {
                return unregister;
            }
            std::mem::replace(&mut state.unregister, unregister)
        }

        pub fn is_ready(&self) -> bool {
            read(&self.state).ready
        }
        pub fn is_closed(&self) -> bool {
            read(&self.state).closed
        }

        fn register_hook<L: 'static>(
            self: &Arc<Self>,
            listener: L,
            select: fn(&mut WatcherState) -> &mut HashMap<u64, L>,
        ) -> Box<dyn FnOnce() + Send> {
            let id = {
                let mut state = write(&self.state);
                if state.closed {
                    None
                } else {
                    let id = state.next_id;
                    state.next_id += 1;
                    select(&mut state).insert(id, listener);
                    Some(id)
                }
            };
            let Some(id) = id else {
                return Box::new(|| {});
            };
            let weak = Arc::downgrade(self);
            Box::new(move || {
                if let Some(watcher) = weak.upgrade() {
                    let removed = select(&mut write(&watcher.state)).remove(&id);
                    drop(removed);
                }
            })
        }

        pub fn on_change(
            self: &Arc<Self>,
            listener: impl Fn(Url) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.register_hook(Arc::new(listener) as ChangeListener, |s| {
                &mut s.change_hooks
            })
        }

        pub fn on_event(
            self: &Arc<Self>,
            listener: impl Fn(WatchEvent) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.register_hook(Arc::new(listener) as EventListener, |s| &mut s.event_hooks)
        }

        pub fn on_ready(
            self: &Arc<Self>,
            listener: impl Fn() + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            let registered = {
                let mut state = write(&self.state);
                if state.closed {
                    None
                } else {
                    let cb: ReadyListener = Arc::new(listener);
                    let id = state.next_id;
                    state.next_id += 1;
                    state.ready_hooks.insert(id, Arc::clone(&cb));
                    Some((state.ready, id, cb))
                }
            };
            let Some((call_now, id, cb)) = registered else {
                return Box::new(|| {});
            };
            if call_now {
                cb();
            }
            let weak = Arc::downgrade(self);
            Box::new(move || {
                if let Some(watcher) = weak.upgrade() {
                    let removed = write(&watcher.state).ready_hooks.remove(&id);
                    drop(removed);
                }
            })
        }

        pub fn on_error(
            self: &Arc<Self>,
            listener: impl Fn(FsError) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.register_hook(Arc::new(listener) as ErrorListener, |s| &mut s.error_hooks)
        }

        pub fn emit_event(&self, event: WatchEvent) {
            if self.is_temporary(&event.url)
                || self
                    .policy
                    .as_ref()
                    .is_some_and(|p| !p.permits(&event.url, FsPermissionSet::WATCH))
            {
                return;
            }
            let (event_listeners, change_listeners) = {
                let state = read(&self.state);
                if state.closed {
                    return;
                }
                (
                    state.event_hooks.values().cloned().collect::<Vec<_>>(),
                    if event.is_file() {
                        state.change_hooks.values().cloned().collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    },
                )
            };
            for listener in event_listeners {
                listener(event.clone());
            }
            for listener in change_listeners {
                listener(event.url.clone());
            }
        }

        pub fn emit_change(&self, url: Url) {
            self.emit_event(WatchEvent {
                url,
                kind: WatchEventKind::Any,
            });
        }

        pub fn emit_ready(&self) {
            let listeners: Vec<ReadyListener> = {
                let mut state = write(&self.state);
                if state.closed || state.ready {
                    return;
                }
                state.ready = true;
                state.ready_hooks.values().cloned().collect()
            };
            for listener in listeners {
                listener();
            }
        }

        pub fn emit_error(&self, error: FsError) {
            let listeners: Vec<ErrorListener> = {
                let state = read(&self.state);
                if state.closed {
                    return;
                }
                state.error_hooks.values().cloned().collect()
            };
            for listener in listeners {
                listener(error.clone());
            }
        }

        pub fn dispose(&self) {
            let (disposer, unregister, c, e, r, er) = {
                let mut state = write(&self.state);
                if state.closed {
                    return;
                }
                state.closed = true;
                (
                    state.disposer.take(),
                    state.unregister.take(),
                    std::mem::take(&mut state.change_hooks),
                    std::mem::take(&mut state.event_hooks),
                    std::mem::take(&mut state.ready_hooks),
                    std::mem::take(&mut state.error_hooks),
                )
            };
            drop((c, e, r, er));
            if let Some(dispose) = disposer {
                dispose();
            }
            if let Some(unreg) = unregister {
                unreg();
            }
        }

        #[doc(hidden)]
        pub fn debug_hook_counts(&self) -> (usize, usize, usize, usize) {
            let state = read(&self.state);
            (
                state.change_hooks.len(),
                state.event_hooks.len(),
                state.ready_hooks.len(),
                state.error_hooks.len(),
            )
        }

        fn is_temporary(&self, url: &Url) -> bool {
            if url.as_str() == self.url.as_str() {
                return false;
            }
            let path = url.path();
            is_temporary_file(path.rsplit('/').next().unwrap_or(path))
        }
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            self.dispose();
        }
    }
}
