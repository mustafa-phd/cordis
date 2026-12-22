macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

pub mod intercept {
    use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::error::{FsError, FsResult};
    use crate::path::{assert_location, is_hierarchical, is_scheme_only};

    items! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
        pub struct FsPermissionSet(u8);
        impl FsPermissionSet {
            pub const NONE: Self = Self(0); pub const READ: Self = Self(1); pub const WRITE: Self = Self(2);
            pub const WATCH: Self = Self(4); pub const READ_WATCH: Self = Self(5); pub const ALL: Self = Self(7);
            pub const fn empty() -> Self { Self::NONE }
            pub const fn all() -> Self { Self::ALL }
            pub const fn is_empty(self) -> bool { self.0 == 0 }
            pub const fn contains(self, o: Self) -> bool { (self.0 & o.0) == o.0 }
            pub const fn intersects(self, o: Self) -> bool { (self.0 & o.0) != 0 }
            pub const fn union(self, o: Self) -> Self { Self(self.0 | o.0) }
            pub const fn intersection(self, o: Self) -> Self { Self(self.0 & o.0) }
            pub const fn bits(self) -> u8 { self.0 }
            pub const fn from_bits_truncate(bits: u8) -> Self { Self(bits & 7) }
        }
        impl BitOr for FsPermissionSet { type Output = Self; fn bitor(self, r: Self) -> Self { Self(self.0 | r.0) } }
        impl BitOrAssign for FsPermissionSet { fn bitor_assign(&mut self, r: Self) { self.0 |= r.0; } }
        impl BitAnd for FsPermissionSet { type Output = Self; fn bitand(self, r: Self) -> Self { Self(self.0 & r.0) } }
        impl BitAndAssign for FsPermissionSet { fn bitand_assign(&mut self, r: Self) { self.0 &= r.0; } }

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct FsInterceptRule { pub prefix: String, pub permissions: FsPermissionSet }
        impl FsInterceptRule {
            pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self { Self { prefix: prefix.into(), permissions } }
        }

        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct FsIntercept { rules: Option<Vec<FsInterceptRule>>, base_url: Option<Url> }
        impl FsIntercept {
            pub fn unrestricted() -> Self { Self::default() }
            pub fn deny_all() -> Self { Self { rules: Some(Vec::new()), base_url: None } }
            pub fn allow(p: impl Into<String>, perms: FsPermissionSet) -> Self { Self { rules: Some(vec![FsInterceptRule::new(p, perms)]), base_url: None } }
            pub fn allow_scheme(s: &str, perms: FsPermissionSet) -> Self { Self::allow(scheme_prefix(s), perms) }
            pub fn with_rule(mut self, p: impl Into<String>, perms: FsPermissionSet) -> Self { self.rules.get_or_insert_with(Vec::new).push(FsInterceptRule::new(p, perms)); self }
            pub fn with_scheme(self, s: &str, perms: FsPermissionSet) -> Self { self.with_rule(scheme_prefix(s), perms) }
            pub fn with_base_url(mut self, base_url: Url) -> Self { self.base_url = Some(base_url); self }
            pub fn is_unrestricted(&self) -> bool { self.rules.is_none() }
            pub fn rules(&self) -> Option<&[FsInterceptRule]> { self.rules.as_deref() }
            pub fn base_url(&self) -> Option<&Url> { self.base_url.as_ref() }
            pub fn intersect(&self, other: &Self) -> Self {
                let base_url = other.base_url.clone().or_else(|| self.base_url.clone());
                let rules = match (&self.rules, &other.rules) {
                    (None, r) | (r, None) => r.clone(),
                    (Some(lhs), Some(rhs)) => {
                        let mut out = Vec::new();
                        for a in lhs {
                            let Ok(na) = normalize_intercept_prefix(&a.prefix) else { continue; };
                            for b in rhs {
                                let perms = a.permissions & b.permissions;
                                if perms.is_empty() { continue; }
                                let Ok(nb) = normalize_intercept_prefix(&b.prefix) else { continue; };
                                let p = if prefix_contains(&na, &nb) { nb } else if prefix_contains(&nb, &na) { na.clone() } else { continue; };
                                push_or_merge(&mut out, p, perms);
                            }
                        }
                        Some(out)
                    }
                };
                Self { rules, base_url }
            }
        }
        fn scheme_prefix(s: &str) -> String { let s = s.to_ascii_lowercase(); if s.ends_with(':') { s } else { format!("{s}:") } }
        fn push_or_merge(rules: &mut Vec<FsInterceptRule>, prefix: String, perms: FsPermissionSet) {
            if let Some(r) = rules.iter_mut().find(|r| r.prefix == prefix) { r.permissions |= perms; }
            else { rules.push(FsInterceptRule::new(prefix, perms)); }
        }
        pub(crate) fn normalize_intercept_prefix(prefix: &str) -> FsResult<String> {
            if prefix.is_empty() { return Ok(String::new()); }
            if is_scheme_only(prefix) { return Ok(prefix.to_ascii_lowercase()); }
            let url = Url::parse(prefix).map_err(|e| FsError::invalid_path(None, format!("invalid intercept prefix {prefix:?}")).with_cause(e))?;
            assert_location(&url)?;
            let h = url.as_str();
            Ok(if is_hierarchical(&url) && !h.ends_with('/') { format!("{h}/") } else { h.to_owned() })
        }
        fn prefix_contains(outer: &str, inner: &str) -> bool {
            if outer.is_empty() { return true; }
            if inner.is_empty() { return false; }
            if let Some(os) = outer.strip_suffix(':') {
                return inner.strip_suffix(':').map_or_else(|| inner.split(':').next() == Some(os), |s| s == os);
            }
            if inner.ends_with(':') { return false; }
            let (ob, ib) = (outer.trim_end_matches('/'), inner.trim_end_matches('/'));
            ib == ob || (ib.len() > ob.len() && ib.starts_with(ob) && ib.as_bytes()[ob.len()] == b'/')
        }
        #[derive(Debug, Clone)]
        pub struct FsPolicy { intercept: FsIntercept, unrestricted: bool, rules: Vec<(String, FsPermissionSet)> }
        impl FsPolicy {
            pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
                let (mut norm, mut rules, unrestricted) = (Vec::new(), Vec::new(), intercept.rules.is_none());
                if let Some(raw) = &intercept.rules {
                    for r in raw { push_or_merge(&mut norm, normalize_intercept_prefix(&r.prefix)?, r.permissions); }
                    rules.extend(norm.iter().filter(|r| !r.permissions.is_empty()).map(|r| (r.prefix.clone(), r.permissions)));
                    rules.sort_by_key(|(p, _)| p.len());
                }
                Ok(Self { intercept: FsIntercept { rules: intercept.rules.as_ref().map(|_| norm), base_url: intercept.base_url }, unrestricted, rules })
            }
            pub fn intercept(&self) -> &FsIntercept { &self.intercept }
            pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
                if self.unrestricted || req.is_empty() { return true; }
                let (href, mut g) = (url.as_str(), FsPermissionSet::NONE);
                self.rules.iter().any(|(p, perms)| { if prefix_contains(p, href) { g |= *perms; } g.contains(req) })
            }
            #[cfg(not(target_arch = "wasm32"))]
            pub(crate) fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
                if self.unrestricted || req.is_empty() || url.scheme() != "file" { return None; }
                let (href, mut g, mut best) = (url.as_str(), FsPermissionSet::NONE, None);
                for (p, perms) in &self.rules {
                    if !prefix_contains(p, href) { continue; }
                    let prev = g;
                    g |= *perms;
                    if p.is_empty() || p.ends_with(':') { if g.contains(req) { return None; } continue; }
                    if g.contains(req) && (best.is_none() || perms.intersects(req) || g != prev) { best = Some(p.trim_end_matches('/')); }
                }
                Url::parse(best?).ok()
            }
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

    pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
    pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
    pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
    pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
    pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;

    items! {
        #[derive(Debug, Clone, Default)]
        pub struct WatchOptions { pub filter: Option<WatchFilter>, pub debounce_ms: Option<u64> }

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum WatchEventKind { Create, Modify, Remove, Any, CreateDir, RemoveDir }
        impl WatchEventKind {
            pub const fn is_dir(self) -> bool { matches!(self, Self::CreateDir | Self::RemoveDir) }
            pub const fn is_file(self) -> bool { !self.is_dir() }
        }

        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct WatchEvent { pub url: Url, pub kind: WatchEventKind }
        impl WatchEvent {
            pub const fn is_dir(&self) -> bool { self.kind.is_dir() }
            pub const fn is_file(&self) -> bool { self.kind.is_file() }
        }

        enum Hook { Change(ChangeListener), Event(EventListener), Ready(ReadyListener), Error(ErrorListener) }

        #[derive(Default)]
        struct State { next_id: u64, hooks: HashMap<u64, Hook>, ready: bool, closed: bool, disposer: Option<WatchDisposer>, unregister: Option<WatchDisposer> }

        pub struct Watcher { url: Url, options: WatchOptions, policy: Option<Arc<FsPolicy>>, state: RwLock<State> }
        impl Watcher {
            pub fn new(url: Url, options: WatchOptions) -> Self { Self { url, options, policy: None, state: RwLock::new(State::default()) } }
            pub fn with_policy(mut self, p: Option<Arc<FsPolicy>>) -> Self { self.policy = p; self }
            pub fn url(&self) -> &Url { &self.url }
            pub fn options(&self) -> &WatchOptions { &self.options }
            pub fn policy(&self) -> Option<&Arc<FsPolicy>> { self.policy.as_ref() }
            pub fn is_ready(&self) -> bool { read(&self.state).ready }
            pub fn is_closed(&self) -> bool { read(&self.state).closed }
            fn swap_slot(&self, v: Option<WatchDisposer>, slot: fn(&mut State) -> &mut Option<WatchDisposer>) -> Option<WatchDisposer> {
                let mut s = write(&self.state);
                if s.closed { v } else { std::mem::replace(slot(&mut s), v) }
            }
            pub(crate) fn set_disposer(&self, d: Option<WatchDisposer>) -> Option<WatchDisposer> { self.swap_slot(d, |s| &mut s.disposer) }
            pub(crate) fn set_unregister(&self, u: Option<WatchDisposer>) -> Option<WatchDisposer> { self.swap_slot(u, |s| &mut s.unregister) }
            pub fn on_change(self: &Arc<Self>, l: impl Fn(Url) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> { self.add_hook(Hook::Change(Arc::new(l))).0 }
            pub fn on_event(self: &Arc<Self>, l: impl Fn(WatchEvent) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> { self.add_hook(Hook::Event(Arc::new(l))).0 }
            pub fn on_error(self: &Arc<Self>, l: impl Fn(FsError) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> { self.add_hook(Hook::Error(Arc::new(l))).0 }
            pub fn on_ready(self: &Arc<Self>, l: impl Fn() + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
                let cb: ReadyListener = Arc::new(l);
                let (unsub, ready) = self.add_hook(Hook::Ready(Arc::clone(&cb)));
                if ready { cb(); }
                unsub
            }
            pub fn emit_change(&self, url: Url) { self.emit_event(WatchEvent { url, kind: WatchEventKind::Any }); }
            fn snap<T>(s: &State, f: impl Fn(&Hook) -> Option<T>) -> Vec<T> { s.hooks.values().filter_map(f).collect() }
            fn add_hook(self: &Arc<Self>, hook: Hook) -> (Box<dyn FnOnce() + Send>, bool) {
                let (id, ready) = {
                    let mut s = write(&self.state);
                    if s.closed { return (Box::new(|| {}), false); }
                    s.next_id += 1;
                    let id = s.next_id;
                    s.hooks.insert(id, hook);
                    (id, s.ready)
                };
                let weak = Arc::downgrade(self);
                (Box::new(move || { if let Some(w) = weak.upgrade() { drop(write(&w.state).hooks.remove(&id)); } }), ready)
            }
            pub fn emit_event(&self, ev: WatchEvent) {
                let is_temp = ev.url.as_str() != self.url.as_str() && is_temporary_file(ev.url.path().rsplit('/').next().unwrap_or(""));
                if is_temp || self.policy.as_ref().is_some_and(|p| !p.permits(&ev.url, FsPermissionSet::WATCH)) { return; }
                let (evs, chs) = {
                    let s = read(&self.state);
                    if s.closed { return; }
                    let evs = Self::snap(&s, |h| match h { Hook::Event(f) => Some(Arc::clone(f)), _ => None });
                    let chs = if ev.is_file() { Self::snap(&s, |h| match h { Hook::Change(f) => Some(Arc::clone(f)), _ => None }) } else { Vec::new() };
                    (evs, chs)
                };
                evs.into_iter().for_each(|l| l(ev.clone()));
                chs.into_iter().for_each(|l| l(ev.url.clone()));
            }
            pub fn emit_ready(&self) {
                let ls = {
                    let mut s = write(&self.state);
                    if s.closed || s.ready { return; }
                    s.ready = true;
                    Self::snap(&s, |h| match h { Hook::Ready(f) => Some(Arc::clone(f)), _ => None })
                };
                ls.into_iter().for_each(|l| l());
            }
            pub fn emit_error(&self, err: FsError) {
                let ls = {
                    let s = read(&self.state);
                    if s.closed { return; }
                    Self::snap(&s, |h| match h { Hook::Error(f) => Some(Arc::clone(f)), _ => None })
                };
                ls.into_iter().for_each(|l| l(err.clone()));
            }
            pub fn dispose(&self) {
                let (d, u, hooks) = {
                    let mut s = write(&self.state);
                    if s.closed { return; }
                    s.closed = true;
                    (s.disposer.take(), s.unregister.take(), std::mem::take(&mut s.hooks))
                };
                drop(hooks);
                if let Some(d) = d { d(); }
                if let Some(u) = u { u(); }
            }
        }
        impl Drop for Watcher { fn drop(&mut self) { self.dispose(); } }
    }
}
