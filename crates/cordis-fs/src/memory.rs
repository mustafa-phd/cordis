//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};

use cordis_core::lock::{read, write};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities,
    DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult,
    RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer,
    Watcher, WriteResult, bytes_stream, now_millis, percent_decode_segment, resolve_path,
};

pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

items! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum MemoryTree { File(Vec<u8>), Dir(BTreeMap<String, MemoryTree>) }
    impl MemoryTree {
        pub fn text(s: impl Into<String>) -> Self { Self::File(s.into().into_bytes()) }
        pub fn bytes(b: impl Into<Vec<u8>>) -> Self { Self::File(b.into()) }
        pub fn empty_dir() -> Self { Self::Dir(BTreeMap::new()) }
        pub fn dir<I: IntoIterator<Item = (K, MemoryTree)>, K: Into<String>>(e: I) -> Self { Self::Dir(e.into_iter().map(|(k, v)| (k.into(), v)).collect()) }
    }

    fn err(c: FsErrorCode, u: &Url, m: impl Into<String>) -> FsError { FsError::new(c, Some(u.clone()), m) }
    fn nf(u: &Url) -> FsError { err(FsErrorCode::NotFound, u, "not found") }
    fn not_dir(u: &Url) -> FsError { err(FsErrorCode::NotADirectory, u, "not a directory") }
    fn is_dir(u: &Url) -> FsError { err(FsErrorCode::IsADirectory, u, "is a directory") }
    fn exists(u: &Url) -> FsError { err(FsErrorCode::AlreadyExists, u, "already exists") }
    fn trailing_slash(u: &Url) -> Url { let mut o = u.clone(); if !o.path().ends_with('/') { let p = format!("{}/", o.path()); o.set_path(&p); } o }

    #[derive(Clone)]
    struct Node { data: Option<Vec<u8>>, mtime: i64, mode: u32, version: String }
    impl Node {
        fn dir(now: i64) -> Self { Self { data: None, mtime: now, mode: 0o755, version: String::new() } }
        fn file(data: Vec<u8>, now: i64, mode: u32, version: String) -> Self { Self { data: Some(data), mtime: now, mode, version } }
        fn is_dir(&self) -> bool { self.data.is_none() }
        fn bytes(&self) -> usize { self.data.as_ref().map_or(0, Vec::len) }
        fn entry_type(&self) -> EntryType { if self.is_dir() { EntryType::Directory } else { EntryType::File } }
        fn stats(&self, cond: bool) -> Stats {
            Stats { entry_type: self.entry_type(), size: self.bytes() as u64, mtime_ms: self.mtime, mode: Some(self.mode), version: (!self.is_dir() && cond).then(|| self.version.clone()), dev: None, ino: None }
        }
    }

    #[derive(Clone, Copy)]
    struct Quotas { max_file: usize, max_total: usize, max_entries: usize, max_seg: usize, max_depth: usize }
    struct Sub { id: u64, root: String, prefix: Vec<String>, watcher: Weak<Watcher>, filter: Option<CompiledWatchFilter> }
    #[derive(Clone)]
    struct Loc { root: String, segs: Vec<String>, trail: bool, url: Url }

    #[derive(Default)]
    struct State { roots: HashMap<String, BTreeMap<Vec<String>, Node>>, total_bytes: usize, total_entries: usize, next_ver: u64, next_sub: u64, subs: Vec<Sub> }
    impl State {
        fn next_version(&mut self) -> String { self.next_ver += 1; format!("v{}", self.next_ver) }
        fn root_mut(&mut self, root: &str, now: i64) -> &mut BTreeMap<Vec<String>, Node> {
            self.roots.entry(root.to_owned()).or_insert_with(|| BTreeMap::from([(Vec::new(), Node::dir(now))]))
        }
        fn parent_ok(&self, root: &str, segs: &[String], url: &Url) -> FsResult<()> {
            let tree = self.roots.get(root).ok_or_else(|| nf(url))?;
            for i in 1..segs.len() {
                match tree.get(&segs[..i]) { Some(n) if n.is_dir() => {} Some(_) => return Err(not_dir(url)), None => return Err(nf(url)) }
            }
            Ok(())
        }
        fn get_node(&self, loc: &Loc, url: &Url) -> FsResult<&Node> {
            self.parent_ok(&loc.root, &loc.segs, url)?;
            let node = self.roots.get(&loc.root).and_then(|t| t.get(&loc.segs)).ok_or_else(|| nf(url))?;
            if loc.trail && !node.is_dir() { return Err(not_dir(url)); }
            Ok(node)
        }
    }

    struct BudgetGuard { budget: Arc<AtomicUsize>, amount: usize }
    impl BudgetGuard {
        fn reserve(budget: &Arc<AtomicUsize>, amount: usize, max_total: usize, url: &Url) -> FsResult<Self> {
            let mut cur = budget.load(Ordering::Acquire);
            loop {
                let next = cur.checked_add(amount).filter(|&n| n <= max_total).ok_or_else(|| err(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
                match budget.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Ok(Self { budget: Arc::clone(budget), amount }),
                    Err(a) => cur = a,
                }
            }
        }
        fn release(&mut self) { if self.amount > 0 { self.budget.fetch_sub(self.amount, Ordering::AcqRel); self.amount = 0; } }
    }
    impl Drop for BudgetGuard { fn drop(&mut self) { self.release(); } }

    fn emit(notes: Vec<(Arc<Watcher>, Url)>) { notes.into_iter().for_each(|(w, u)| w.emit_change(u)); }

    pub struct MemoryFs { capabilities: Capabilities, clock: ClockFn, quotas: Quotas, budget: Arc<AtomicUsize>, state: Arc<RwLock<State>> }
    impl Default for MemoryFs { fn default() -> Self { Self::new() } }
    impl MemoryFs {
        pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
        pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
        pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
        pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;
        pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;
        pub const FULL_CAPABILITIES: Capabilities = Capabilities {
            range: Some(RangeCapability::Signed), atomic: true, exclusive: true,
            conditional: ConditionalCapabilities { stat: true, read: true, write: true }, append: true,
        };
        pub fn new() -> Self { Self::with_capabilities(Self::FULL_CAPABILITIES) }
        pub fn with_capabilities(capabilities: Capabilities) -> Self {
            Self {
                capabilities, clock: Arc::new(now_millis),
                quotas: Quotas { max_file: Self::DEFAULT_MAX_FILE_BYTES, max_total: Self::DEFAULT_MAX_TOTAL_BYTES, max_entries: Self::DEFAULT_MAX_ENTRIES, max_seg: Self::DEFAULT_MAX_SEGMENT_BYTES, max_depth: Self::DEFAULT_MAX_PATH_DEPTH },
                budget: Arc::new(AtomicUsize::new(0)), state: Arc::new(RwLock::new(State { next_sub: 1, ..Default::default() })),
            }
        }
        pub fn with_clock(mut self, c: ClockFn) -> Self { self.clock = c; self }
        pub fn with_max_file_bytes(mut self, n: usize) -> Self { self.quotas.max_file = n; self }
        pub fn with_max_total_bytes(mut self, n: usize) -> Self { self.quotas.max_total = n; self }
        pub fn with_max_entries(mut self, n: usize) -> Self { self.quotas.max_entries = n; self }
        pub fn with_max_segment_bytes(mut self, n: usize) -> Self { self.quotas.max_seg = n; self }
        pub fn with_max_path_depth(mut self, n: usize) -> Self { self.quotas.max_depth = n; self }
    }
}

fn locate(url: &Url, q: Quotas) -> FsResult<Loc> {
    let root = format!("{}://{}/", url.scheme(), url.host_str().unwrap_or(""));
    let path = url.path();
    let trail = path.len() > 1 && path.ends_with('/');
    let mut segs = Vec::new();
    for raw in path.split('/').filter(|s| !s.is_empty()) {
        let dec = percent_decode_segment(raw, url)?;
        if dec.len() > q.max_seg {
            return Err(FsError::invalid_path(Some(url.clone()), "segment too long"));
        }
        segs.push(dec);
    }
    if segs.len() > q.max_depth {
        return Err(FsError::invalid_path(Some(url.clone()), "path too deep"));
    }
    Ok(Loc {
        root,
        segs,
        trail,
        url: url.clone(),
    })
}

fn check_quotas(
    st: &State,
    q: Quotas,
    bd: isize,
    ed: isize,
    flen: Option<usize>,
    url: &Url,
) -> FsResult<()> {
    if flen.is_some_and(|n| n > q.max_file) {
        return Err(err(FsErrorCode::Unknown, url, "exceeds max_file_bytes"));
    }
    if bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total {
        return Err(err(FsErrorCode::Unknown, url, "exceeds max_total_bytes"));
    }
    if ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries {
        return Err(err(FsErrorCode::Unknown, url, "exceeds max_entries"));
    }
    Ok(())
}

fn apply_delta(st: &mut State, budget: &AtomicUsize, bd: isize, ed: isize) {
    if bd >= 0 {
        st.total_bytes += bd as usize;
        budget.fetch_add(bd as usize, Ordering::AcqRel);
    } else {
        st.total_bytes = st.total_bytes.saturating_sub((-bd) as usize);
        budget.fetch_sub((-bd) as usize, Ordering::AcqRel);
    }
    if ed >= 0 {
        st.total_entries += ed as usize;
    } else {
        st.total_entries = st.total_entries.saturating_sub((-ed) as usize);
    }
}

fn notify(st: &mut State, root: &str, segs: &[String], url: &Url) -> Vec<(Arc<Watcher>, Url)> {
    let mut out = Vec::new();
    st.subs.retain(|sub| {
        let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
            return false;
        };
        if sub.root != root || segs.len() < sub.prefix.len() || !segs.starts_with(&sub.prefix) {
            return true;
        }
        let ok = segs.len() == sub.prefix.len()
            || sub
                .filter
                .as_ref()
                .is_none_or(|f| f.matches(&segs[sub.prefix.len()..].join("/"), false));
        if ok {
            out.push((w, url.clone()));
        }
        true
    });
    out
}

impl MemoryFs {
    pub fn populate(
        &self,
        mount_prefix: &str,
        tree: &BTreeMap<String, MemoryTree>,
    ) -> FsResult<()> {
        let base = if mount_prefix.is_empty() {
            Url::parse("memory:///").unwrap()
        } else if let Some(sc) = mount_prefix.strip_suffix(':') {
            Url::parse(&format!("{sc}:///"))
                .map_err(|e| FsError::invalid_path(None, e.to_string()))?
        } else {
            let u =
                Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
            crate::assert_location(&u)?;
            trailing_slash(&u)
        };
        let mut ops = Vec::new();
        fn collect(
            tree: &BTreeMap<String, MemoryTree>,
            base: &Url,
            q: Quotas,
            out: &mut Vec<(Loc, Option<Vec<u8>>)>,
        ) -> FsResult<()> {
            for (k, v) in tree {
                let url = if crate::is_url(k) {
                    let u =
                        Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
                    crate::assert_location(&u)?;
                    u
                } else {
                    resolve_path(k.as_str(), Some(base))?
                };
                let loc = locate(&url, q)?;
                match v {
                    MemoryTree::File(data) => {
                        if loc.trail || loc.segs.is_empty() {
                            return Err(is_dir(&url));
                        }
                        if data.len() > q.max_file {
                            return Err(err(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"));
                        }
                        out.push((loc, Some(data.clone())));
                    }
                    MemoryTree::Dir(children) => {
                        out.push((loc, None));
                        collect(children, &trailing_slash(&url), q, out)?;
                    }
                }
            }
            Ok(())
        }
        collect(tree, &base, self.quotas, &mut ops)?;
        let now = (self.clock)();
        let mut st = write(&self.state);
        let (mut sim, mut bd, mut ed) = (st.roots.clone(), 0isize, 0isize);
        for (loc, data) in &ops {
            let t = sim
                .entry(loc.root.clone())
                .or_insert_with(|| BTreeMap::from([(Vec::new(), Node::dir(now))]));
            for i in 1..loc.segs.len() {
                let p = loc.segs[..i].to_vec();
                match t.get(&p) {
                    Some(n) if n.is_dir() => {}
                    Some(_) => return Err(not_dir(&loc.url)),
                    None => {
                        t.insert(p, Node::dir(now));
                        ed += 1;
                    }
                }
            }
            match data {
                Some(bytes) => {
                    if let Some(prev) = t.get(&loc.segs) {
                        if prev.is_dir() {
                            return Err(is_dir(&loc.url));
                        }
                        bd += bytes.len() as isize - prev.bytes() as isize;
                    } else {
                        bd += bytes.len() as isize;
                        ed += 1;
                    }
                    let v = st.next_version();
                    t.insert(loc.segs.clone(), Node::file(bytes.clone(), now, 0o644, v));
                }
                None => match t.get(&loc.segs) {
                    Some(n) if n.is_dir() => {}
                    Some(_) => return Err(not_dir(&loc.url)),
                    None => {
                        t.insert(loc.segs.clone(), Node::dir(now));
                        ed += 1;
                    }
                },
            }
        }
        let ref_u = ops
            .first()
            .map(|(l, _)| l.url.clone())
            .unwrap_or_else(|| Url::parse("memory:///").unwrap());
        check_quotas(&st, self.quotas, bd, ed, None, &ref_u)?;
        st.roots = sim;
        apply_delta(&mut st, &self.budget, bd, ed);
        Ok(())
    }

    fn edit_node(
        &self,
        url: &Url,
        file_only: bool,
        f: impl FnOnce(&mut Node, &mut State, &AtomicUsize, Quotas) -> FsResult<()>,
    ) -> FsResult<()> {
        let loc = locate(url, self.quotas)?;
        if file_only && (loc.trail || loc.segs.is_empty()) {
            return Err(is_dir(url));
        }
        let mut st = write(&self.state);
        st.parent_ok(&loc.root, &loc.segs, url)?;
        let mut node = st
            .roots
            .get_mut(&loc.root)
            .and_then(|t| t.remove(&loc.segs))
            .ok_or_else(|| nf(url))?;
        let res = if loc.trail && !node.is_dir() {
            Err(not_dir(url))
        } else if file_only && node.is_dir() {
            Err(is_dir(url))
        } else {
            f(&mut node, &mut st, &self.budget, self.quotas)
        };
        st.roots
            .get_mut(&loc.root)
            .unwrap()
            .insert(loc.segs.clone(), node);
        res?;
        let notes = notify(&mut st, &loc.root, &loc.segs, url);
        drop(st);
        emit(notes);
        Ok(())
    }
}

macro_rules! sync_ops {
    ($(fn $name:ident(&$this:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty { $($body:tt)* })*) => {
        $(fn $name(&$this $(, $arg: $ty)*) -> BoxFuture<'_, FsResult<$ret>> {
            Box::pin(async move { $($body)* })
        })*
    };
}

impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps::WITHOUT_SYMLINKS
    }

    sync_ops! {
        fn read(&self, url: Url, opts: ReadOptions) -> ReadResult {
            let loc = locate(&url, self.quotas)?;
            if loc.trail || loc.segs.is_empty() {
                return Err(if opts.if_match.is_some() { err(FsErrorCode::VersionMismatch, &url, "version mismatch") } else { is_dir(&url) });
            }
            let st = read(&self.state);
            let node = match st.get_node(&loc, &url) {
                Ok(n) => n,
                Err(e) if e.code == FsErrorCode::NotFound && opts.if_match.is_some() => return Err(err(FsErrorCode::VersionMismatch, &url, "version mismatch")),
                Err(e) => return Err(e),
            };
            if node.is_dir() {
                return Err(if opts.if_match.is_some() { err(FsErrorCode::VersionMismatch, &url, "version mismatch") } else { is_dir(&url) });
            }
            if let Some(ref exp) = opts.if_match && node.version != *exp {
                return Err(err(FsErrorCode::VersionMismatch, &url, "version mismatch"));
            }
            let data = node.data.as_deref().unwrap_or(&[]);
            let len = data.len() as u64;
            let off = |i: i64| if i < 0 { len.saturating_sub(i.unsigned_abs()) } else { (i as u64).min(len) } as usize;
            let from = opts.start.map_or(0, off);
            let to = opts.end.map_or(data.len(), off).max(from);
            Ok(ReadResult { stream: bytes_stream(data[from..to].to_vec()), version: self.capabilities.conditional.read.then(|| node.version.clone()) })
        }
        fn access(&self, url: Url, mode: AccessMode) -> () {
            let loc = locate(&url, self.quotas)?;
            let st = read(&self.state);
            let m = if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) { 0o755 } else { st.get_node(&loc, &url)?.mode };
            let bit = match mode { AccessMode::Exists => 0, AccessMode::Read => 0o444, AccessMode::Write => 0o222, AccessMode::Execute => 0o111 };
            if bit != 0 && (m & bit) == 0 { Err(err(FsErrorCode::PermissionDenied, &url, "permission denied")) } else { Ok(()) }
        }
        fn set_permissions(&self, url: Url, mode: u32) -> () {
            self.edit_node(&url, false, |n, st, _, _| { n.mode = mode & 0o7777; if !n.is_dir() { n.version = st.next_version(); } Ok(()) })
        }
        fn set_times(&self, url: Url, _a: Option<i64>, m: Option<i64>) -> () {
            self.edit_node(&url, false, |n, st, _, _| { if let Some(ms) = m { n.mtime = ms; if !n.is_dir() { n.version = st.next_version(); } } Ok(()) })
        }
        fn set_len(&self, url: Url, size: u64) -> () {
            let now = (self.clock)();
            self.edit_node(&url, true, |n, st, budget, q| {
                let nl = usize::try_from(size).map_err(|_| err(FsErrorCode::Unknown, &url, "size overflow"))?;
                let bd = nl as isize - n.bytes() as isize;
                check_quotas(st, q, bd, 0, Some(nl), &url)?;
                if let Some(ref mut d) = n.data { d.resize(nl, 0); }
                n.mtime = now; n.version = st.next_version();
                apply_delta(st, budget, bd, 0);
                Ok(())
            })
        }
        fn rename(&self, src: Url, dest: Url) -> () {
            let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
            if sl.root != dl.root { return Err(err(FsErrorCode::CrossesDevices, &src, "cross-root rename")); }
            if sl.segs.is_empty() || dl.segs.is_empty() { return Err(err(FsErrorCode::PermissionDenied, &src, "cannot rename root")); }
            if sl.segs == dl.segs {
                let st = read(&self.state);
                if dl.trail && !st.get_node(&sl, &src)?.is_dir() { return Err(not_dir(&dest)); }
                return Ok(());
            }
            if dl.segs.starts_with(&sl.segs) { return Err(FsError::invalid_path(Some(dest), "cannot rename into self")); }
            let now = (self.clock)();
            let notes = {
                let mut st = write(&self.state);
                st.parent_ok(&sl.root, &sl.segs, &src)?; st.parent_ok(&dl.root, &dl.segs, &dest)?;
                let src_dir = st.get_node(&sl, &src)?.is_dir();
                if dl.trail && !src_dir { return Err(not_dir(&dest)); }
                let mut dst_rem = Vec::new();
                if let Some(tree) = st.roots.get(&dl.root) && let Some(dn) = tree.get(&dl.segs) {
                    if dn.is_dir() != src_dir { return Err(if dn.is_dir() { is_dir(&dest) } else { not_dir(&dest) }); }
                    if dn.is_dir() && tree.keys().any(|k| k.len() > dl.segs.len() && k.starts_with(&dl.segs)) { return Err(err(FsErrorCode::DirectoryNotEmpty, &dest, "dir not empty")); }
                    dst_rem.push(dl.segs.clone());
                }
                let moved: Vec<_> = st.roots.get(&sl.root).unwrap().iter()
                    .filter(|(k, _)| *k == &sl.segs || (k.len() > sl.segs.len() && k.starts_with(&sl.segs)))
                    .map(|(k, v)| (k.clone(), v.clone())).collect();
                for (k, _) in &moved { if dl.segs.len() + k.len() - sl.segs.len() > self.quotas.max_depth { return Err(FsError::invalid_path(Some(dest), "depth exceeds max_path_depth")); } }
                let (mut bd, mut ed, mut moved_files) = (0isize, 0isize, Vec::new());
                let tree = st.roots.get_mut(&sl.root).unwrap();
                for k in dst_rem { if let Some(old) = tree.remove(&k) { bd -= old.bytes() as isize; ed -= 1; } }
                for (k, _) in &moved { tree.remove(k); }
                for (k, n) in moved {
                    let mut nk = dl.segs.clone(); nk.extend_from_slice(&k[sl.segs.len()..]);
                    if !n.is_dir() { moved_files.push(nk.clone()); }
                    tree.insert(nk, n);
                }
                if let Some(p) = tree.get_mut(&sl.segs[..sl.segs.len() - 1]) { p.mtime = now; }
                if let Some(p) = tree.get_mut(&dl.segs[..dl.segs.len() - 1]) { p.mtime = now; }
                apply_delta(&mut st, &self.budget, bd, ed);
                let mut n = Vec::new();
                if src_dir {
                    let root_u = Url::parse(&dl.root).unwrap();
                    for segs in moved_files { if let Ok(u) = resolve_path(segs.clone(), Some(&root_u)) { n.extend(notify(&mut st, &dl.root, &segs, &u)); } }
                } else { n.extend(notify(&mut st, &dl.root, &dl.segs, &dest)); }
                n
            };
            emit(notes); Ok(())
        }
        fn remove(&self, url: Url, recursive: bool) -> () {
            let loc = locate(&url, self.quotas)?;
            if loc.segs.is_empty() { return Err(err(FsErrorCode::PermissionDenied, &url, "cannot remove root")); }
            let now = (self.clock)();
            let notes = {
                let mut st = write(&self.state);
                let dir = st.get_node(&loc, &url)?.is_dir();
                let keys: Vec<_> = st.roots.get(&loc.root).unwrap().keys().filter(|k| *k == &loc.segs || (k.len() > loc.segs.len() && k.starts_with(&loc.segs))).cloned().collect();
                if dir && !recursive && keys.len() > 1 { return Err(err(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty")); }
                let (mut bd, mut ed) = (0isize, 0isize);
                let tree = st.roots.get_mut(&loc.root).unwrap();
                for k in keys { if let Some(old) = tree.remove(&k) { bd -= old.bytes() as isize; ed -= 1; } }
                if let Some(p) = tree.get_mut(&loc.segs[..loc.segs.len() - 1]) { p.mtime = now; }
                apply_delta(&mut st, &self.budget, bd, ed);
                notify(&mut st, &loc.root, &loc.segs, &url)
            };
            emit(notes); Ok(())
        }
        fn stat(&self, url: Url, _follow: bool) -> Stats {
            let loc = locate(&url, self.quotas)?;
            let st = read(&self.state);
            if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) { return Ok(Node::dir((self.clock)()).stats(self.capabilities.conditional.stat)); }
            Ok(st.get_node(&loc, &url)?.stats(self.capabilities.conditional.stat))
        }
        fn readdir(&self, url: Url) -> DirEntryStream {
            let loc = locate(&url, self.quotas)?;
            let st = read(&self.state);
            if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) { return Ok(Box::pin(stream::empty()) as DirEntryStream); }
            if !st.get_node(&loc, &url)?.is_dir() { return Err(not_dir(&url)); }
            let entries: Vec<FsResult<DirEntry>> = st.roots.get(&loc.root).unwrap().iter()
                .filter(|(k, _)| k.len() == loc.segs.len() + 1 && k.starts_with(&loc.segs))
                .map(|(k, n)| Ok(DirEntry { name: k.last().unwrap().clone(), entry_type: n.entry_type() })).collect();
            Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
        }
        fn mkdir(&self, url: Url, recursive: bool) -> () {
            let loc = locate(&url, self.quotas)?;
            let now = (self.clock)();
            let notes = {
                let mut st = write(&self.state);
                st.root_mut(&loc.root, now);
                if loc.segs.is_empty() { return if recursive { Ok(()) } else { Err(exists(&url)) }; }
                let mut to_add = Vec::new();
                for i in 1..=loc.segs.len() {
                    let p = &loc.segs[..i];
                    match st.roots.get(&loc.root).and_then(|t| t.get(p)) {
                        Some(n) if i == loc.segs.len() => return if recursive && n.is_dir() { Ok(()) } else { Err(exists(&url)) },
                        Some(n) if n.is_dir() => {}
                        Some(_) => return Err(not_dir(&url)),
                        None if i < loc.segs.len() && !recursive => return Err(nf(&url)),
                        None => to_add.push(p.to_vec()),
                    }
                }
                check_quotas(&st, self.quotas, 0, to_add.len() as isize, None, &url)?;
                let (ed, first_par) = (to_add.len() as isize, to_add.first().map(|p| p[..p.len() - 1].to_vec()));
                let tree = st.root_mut(&loc.root, now);
                if let Some(fp) = first_par && let Some(p) = tree.get_mut(&fp) { p.mtime = now; }
                for p in to_add { tree.insert(p, Node::dir(now)); }
                apply_delta(&mut st, &self.budget, 0, ed);
                notify(&mut st, &loc.root, &loc.segs, &url)
            };
            emit(notes); Ok(())
        }
        fn copy(&self, src: Url, dest: Url, exclusive: bool, _atomic: bool) -> () {
            let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
            if sl.trail || sl.segs.is_empty() { return Err(is_dir(&src)); }
            if dl.trail || dl.segs.is_empty() { return Err(is_dir(&dest)); }
            let now = (self.clock)();
            let notes = {
                let mut st = write(&self.state);
                let sn = st.get_node(&sl, &src)?.clone();
                if sn.is_dir() { return Err(is_dir(&src)); }
                st.root_mut(&dl.root, now); st.parent_ok(&dl.root, &dl.segs, &dest)?;
                let prev = st.roots.get(&dl.root).and_then(|t| t.get(&dl.segs)).cloned();
                if exclusive && prev.is_some() { return Err(exists(&dest)); }
                if prev.as_ref().is_some_and(Node::is_dir) { return Err(is_dir(&dest)); }
                let (bd, ed) = (sn.bytes() as isize - prev.as_ref().map_or(0, Node::bytes) as isize, if prev.is_some() { 0 } else { 1 });
                check_quotas(&st, self.quotas, bd, ed, Some(sn.bytes()), &dest)?;
                let v = st.next_version();
                let tree = st.root_mut(&dl.root, now);
                if prev.is_none() && let Some(p) = tree.get_mut(&dl.segs[..dl.segs.len() - 1]) { p.mtime = now; }
                tree.insert(dl.segs.clone(), Node::file(sn.data.unwrap_or_default(), now, sn.mode, v));
                apply_delta(&mut st, &self.budget, bd, ed);
                notify(&mut st, &dl.root, &dl.segs, &dest)
            };
            emit(notes); Ok(())
        }
    }

    fn write(
        &self,
        url: Url,
        mut body: ByteStream,
        opts: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async move {
            let loc = locate(&url, self.quotas)?;
            if loc.trail || loc.segs.is_empty() {
                return Err(if opts.if_match.is_some() {
                    err(FsErrorCode::VersionMismatch, &url, "version mismatch")
                } else {
                    is_dir(&url)
                });
            }
            let mut credit = if opts.append {
                0
            } else {
                read(&self.state)
                    .roots
                    .get(&loc.root)
                    .and_then(|t| t.get(&loc.segs))
                    .filter(|n| !n.is_dir())
                    .map_or(0, Node::bytes)
            };
            let (mut incoming, mut guards) = (Vec::new(), Vec::new());
            while let Some(c) = body.next().await {
                let c = c?;
                if c.is_empty() {
                    continue;
                }
                if incoming.len().saturating_add(c.len()) > self.quotas.max_file {
                    return Err(err(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"));
                }
                let need = c.len().saturating_sub(credit);
                credit = credit.saturating_sub(c.len());
                if need > 0 {
                    guards.push(BudgetGuard::reserve(
                        &self.budget,
                        need,
                        self.quotas.max_total,
                        &url,
                    )?);
                }
                incoming.extend_from_slice(&c);
            }
            let now = (self.clock)();
            let (ver, notes) = {
                let mut st = write(&self.state);
                st.root_mut(&loc.root, now);
                if let Err(e) = st.parent_ok(&loc.root, &loc.segs, &url) {
                    return Err(
                        if e.code == FsErrorCode::NotFound && opts.if_match.is_some() {
                            err(FsErrorCode::VersionMismatch, &url, "version mismatch")
                        } else {
                            e
                        },
                    );
                }
                let prev = st
                    .roots
                    .get(&loc.root)
                    .and_then(|t| t.get(&loc.segs))
                    .cloned();
                if let Some(ref exp) = opts.if_match
                    && !matches!(&prev, Some(n) if !n.is_dir() && n.version == *exp)
                {
                    return Err(err(FsErrorCode::VersionMismatch, &url, "version mismatch"));
                }
                if opts.exclusive && prev.is_some() {
                    return Err(exists(&url));
                }
                if prev.as_ref().is_some_and(Node::is_dir) {
                    return Err(is_dir(&url));
                }
                let created = prev.is_none();
                let (data, mode, pb, ed) = match prev {
                    Some(mut p) => {
                        let pb = p.bytes();
                        let d = if opts.append {
                            let mut v = p.data.take().unwrap_or_default();
                            v.extend_from_slice(&incoming);
                            v
                        } else {
                            incoming
                        };
                        (d, opts.mode.unwrap_or(p.mode) & 0o7777, pb, 0isize)
                    }
                    None => (incoming, opts.mode.unwrap_or(0o644) & 0o7777, 0, 1isize),
                };
                guards.iter_mut().for_each(BudgetGuard::release);
                let bd = data.len() as isize - pb as isize;
                check_quotas(&st, self.quotas, bd, ed, Some(data.len()), &url)?;
                let ver = st.next_version();
                let tree = st.root_mut(&loc.root, now);
                if created && let Some(p) = tree.get_mut(&loc.segs[..loc.segs.len() - 1]) {
                    p.mtime = now;
                }
                tree.insert(loc.segs.clone(), Node::file(data, now, mode, ver.clone()));
                apply_delta(&mut st, &self.budget, bd, ed);
                (ver, notify(&mut st, &loc.root, &loc.segs, &url))
            };
            emit(notes);
            Ok(WriteResult {
                version: self.capabilities.conditional.write.then_some(ver),
            })
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let loc = locate(watcher.url(), self.quotas)?;
        let filter = watcher
            .options()
            .filter
            .as_ref()
            .map(CompiledWatchFilter::compile)
            .transpose()?;
        let id = {
            let mut st = write(&self.state);
            let id = st.next_sub;
            st.next_sub += 1;
            st.subs.push(Sub {
                id,
                root: loc.root,
                prefix: loc.segs,
                watcher: Arc::downgrade(&watcher),
                filter,
            });
            id
        };
        watcher.emit_ready();
        let state = Arc::clone(&self.state);
        Ok(Box::new(move || write(&state).subs.retain(|s| s.id != id)))
    }
}
