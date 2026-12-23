//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
    BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, DirEntry,
    DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability,
    ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer, Watcher,
    WriteResult, bytes_stream,
    error::fserr,
    now_millis,
    path::{clamp_range, with_trailing_slash},
    percent_decode_segment, resolve_path,
};
use cordis_core::lock::{read, write};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    ops::Bound,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};
use url::Url;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryTree {
    File(Vec<u8>),
    Dir(BTreeMap<String, MemoryTree>),
}
impl MemoryTree {
    pub fn text(s: impl Into<String>) -> Self {
        Self::File(s.into().into_bytes())
    }
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self::File(b.into())
    }
    pub fn dir<I: IntoIterator<Item = (K, MemoryTree)>, K: Into<String>>(e: I) -> Self {
        Self::Dir(e.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }
}
fn nf(u: &Url) -> FsError {
    fserr(FsErrorCode::NotFound, u, "not found")
}
fn not_dir(u: &Url) -> FsError {
    fserr(FsErrorCode::NotADirectory, u, "not a directory")
}
fn is_dir(u: &Url) -> FsError {
    fserr(FsErrorCode::IsADirectory, u, "is a directory")
}
fn exists(u: &Url) -> FsError {
    fserr(FsErrorCode::AlreadyExists, u, "already exists")
}
fn ver_err(u: &Url) -> FsError {
    fserr(FsErrorCode::VersionMismatch, u, "version mismatch")
}
fn in_subtree(k: &[String], pre: &[String]) -> bool {
    k.len() >= pre.len() && k.starts_with(pre)
}
fn has_children(tree: &BTreeMap<Vec<String>, Node>, prefix: &[String]) -> bool {
    tree.range::<[String], _>((Bound::Excluded(prefix), Bound::Unbounded))
        .next()
        .is_some_and(|(k, _)| k.starts_with(prefix))
}
fn subtree_keys(tree: &BTreeMap<Vec<String>, Node>, prefix: &[String]) -> Vec<Vec<String>> {
    tree.range::<[String], _>((Bound::Included(prefix), Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(prefix))
        .map(|(k, _)| k.clone())
        .collect()
}
#[derive(Clone)]
struct Node {
    data: Option<Vec<u8>>,
    mtime: i64,
    mode: u32,
    version: String,
}
impl Node {
    fn dir(now: i64) -> Self {
        Self {
            data: None,
            mtime: now,
            mode: 0o755,
            version: String::new(),
        }
    }
    fn file(data: Vec<u8>, now: i64, mode: u32, version: String) -> Self {
        Self {
            data: Some(data),
            mtime: now,
            mode,
            version,
        }
    }
    fn is_dir(&self) -> bool {
        self.data.is_none()
    }
    fn bytes(&self) -> usize {
        self.data.as_ref().map_or(0, Vec::len)
    }
    fn entry_type(&self) -> EntryType {
        if self.is_dir() {
            EntryType::Directory
        } else {
            EntryType::File
        }
    }
    fn stats(&self) -> Stats {
        Stats {
            entry_type: self.entry_type(),
            size: self.bytes() as u64,
            mtime_ms: self.mtime,
            mode: Some(self.mode),
            version: (!self.is_dir()).then(|| self.version.clone()),
            dev: None,
            ino: None,
        }
    }
}
#[derive(Clone, Copy)]
struct Quotas {
    max_file: usize,
    max_total: usize,
    max_entries: usize,
    max_seg: usize,
    max_depth: usize,
}
struct Sub {
    id: u64,
    root: String,
    prefix: Vec<String>,
    watcher: Weak<Watcher>,
    filter: Option<CompiledWatchFilter>,
}
#[derive(Clone)]
struct Loc {
    root: String,
    segs: Vec<String>,
    trail: bool,
    url: Url,
}
#[derive(Default)]
struct State {
    roots: HashMap<String, BTreeMap<Vec<String>, Node>>,
    total_bytes: usize,
    total_entries: usize,
    next_ver: u64,
    next_sub: u64,
    subs: Vec<Sub>,
}
impl State {
    fn next_version(&mut self) -> String {
        self.next_ver += 1;
        format!("v{}", self.next_ver)
    }
    fn root_mut(&mut self, root: &str, now: i64) -> &mut BTreeMap<Vec<String>, Node> {
        self.roots
            .entry(root.to_owned())
            .or_insert_with(|| BTreeMap::from([(Vec::new(), Node::dir(now))]))
    }
    fn parent_ok(&self, root: &str, segs: &[String], url: &Url) -> FsResult<()> {
        let tree = self.roots.get(root).ok_or_else(|| nf(url))?;
        for i in 1..segs.len() {
            match tree.get(&segs[..i]) {
                Some(n) if n.is_dir() => {}
                Some(_) => return Err(not_dir(url)),
                None => return Err(nf(url)),
            }
        }
        Ok(())
    }
    fn get_node(&self, loc: &Loc, url: &Url) -> FsResult<&Node> {
        self.parent_ok(&loc.root, &loc.segs, url)?;
        let node = self
            .roots
            .get(&loc.root)
            .and_then(|t| t.get(&loc.segs))
            .ok_or_else(|| nf(url))?;
        if loc.trail && !node.is_dir() {
            return Err(not_dir(url));
        }
        Ok(node)
    }
}
struct BudgetGuard {
    budget: Arc<AtomicUsize>,
    amount: usize,
}
impl BudgetGuard {
    fn reserve(
        budget: &Arc<AtomicUsize>,
        amount: usize,
        max_total: usize,
        url: &Url,
    ) -> FsResult<Self> {
        let mut cur = budget.load(Ordering::Acquire);
        loop {
            let next = cur
                .checked_add(amount)
                .filter(|&n| n <= max_total)
                .ok_or_else(|| fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
            match budget.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Self {
                        budget: Arc::clone(budget),
                        amount,
                    });
                }
                Err(a) => cur = a,
            }
        }
    }
    fn release(&mut self) {
        if self.amount > 0 {
            self.budget.fetch_sub(self.amount, Ordering::AcqRel);
            self.amount = 0;
        }
    }
}
impl Drop for BudgetGuard {
    fn drop(&mut self) {
        self.release();
    }
}
fn emit(notes: Vec<(Arc<Watcher>, Url)>) {
    notes.into_iter().for_each(|(w, u)| w.emit_change(u));
}
fn locate(url: &Url, q: Quotas) -> FsResult<Loc> {
    let (root, path) = (
        format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")),
        url.path(),
    );
    let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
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
        return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_file_bytes"));
    }
    if bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total {
        return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"));
    }
    if ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries {
        return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_entries"));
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
        if sub.root != root || !in_subtree(segs, &sub.prefix) {
            return true;
        }
        if segs.len() == sub.prefix.len()
            || sub
                .filter
                .as_ref()
                .is_none_or(|f| f.matches(&segs[sub.prefix.len()..].join("/"), false))
        {
            out.push((w, url.clone()));
        }
        true
    });
    out
}

pub struct MemoryFs {
    quotas: Quotas,
    budget: Arc<AtomicUsize>,
    state: Arc<RwLock<State>>,
}
impl Default for MemoryFs {
    fn default() -> Self {
        Self::new()
    }
}
impl MemoryFs {
    pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
    pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
    pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;
    pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;
    pub const FULL_CAPABILITIES: Capabilities = Capabilities {
        range: Some(RangeCapability::Signed),
        atomic: true,
        exclusive: true,
        conditional: ConditionalCapabilities {
            stat: true,
            read: true,
            write: true,
        },
        append: true,
    };
    pub fn new() -> Self {
        Self {
            quotas: Quotas {
                max_file: Self::DEFAULT_MAX_FILE_BYTES,
                max_total: Self::DEFAULT_MAX_TOTAL_BYTES,
                max_entries: Self::DEFAULT_MAX_ENTRIES,
                max_seg: Self::DEFAULT_MAX_SEGMENT_BYTES,
                max_depth: Self::DEFAULT_MAX_PATH_DEPTH,
            },
            budget: Arc::new(AtomicUsize::new(0)),
            state: Arc::new(RwLock::new(State {
                next_sub: 1,
                ..Default::default()
            })),
        }
    }
    pub fn with_max_file_bytes(mut self, n: usize) -> Self {
        self.quotas.max_file = n;
        self
    }
    pub fn with_max_entries(mut self, n: usize) -> Self {
        self.quotas.max_entries = n;
        self
    }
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
            with_trailing_slash(&u)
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
                            return Err(fserr(
                                FsErrorCode::Unknown,
                                &url,
                                "exceeds max_file_bytes",
                            ));
                        }
                        out.push((loc, Some(data.clone())));
                    }
                    MemoryTree::Dir(children) => {
                        out.push((loc, None));
                        collect(children, &with_trailing_slash(&url), q, out)?;
                    }
                }
            }
            Ok(())
        }
        collect(tree, &base, self.quotas, &mut ops)?;
        enum OverlayEntry {
            Dir,
            File(usize),
        }
        enum Existing {
            Dir,
            File(usize),
            Missing,
        }
        fn lookup(
            overlay: &HashMap<String, BTreeMap<Vec<String>, OverlayEntry>>,
            roots: &HashMap<String, BTreeMap<Vec<String>, Node>>,
            root: &str,
            segs: &[String],
        ) -> Existing {
            if let Some(entry) = overlay.get(root).and_then(|t| t.get(segs)) {
                return match entry {
                    OverlayEntry::Dir => Existing::Dir,
                    OverlayEntry::File(len) => Existing::File(*len),
                };
            }
            if let Some(node) = roots.get(root).and_then(|t| t.get(segs)) {
                return if node.is_dir() {
                    Existing::Dir
                } else {
                    Existing::File(node.bytes())
                };
            }
            if segs.is_empty() {
                Existing::Dir
            } else {
                Existing::Missing
            }
        }
        let (now, mut st) = (now_millis(), write(&self.state));
        let (mut overlay, mut bd, mut ed) = (
            HashMap::<String, BTreeMap<Vec<String>, OverlayEntry>>::new(),
            0isize,
            0isize,
        );
        for (loc, data) in &ops {
            for i in 1..loc.segs.len() {
                let p = &loc.segs[..i];
                match lookup(&overlay, &st.roots, &loc.root, p) {
                    Existing::Dir => {}
                    Existing::File(_) => return Err(not_dir(&loc.url)),
                    Existing::Missing => {
                        overlay
                            .entry(loc.root.clone())
                            .or_default()
                            .insert(p.to_vec(), OverlayEntry::Dir);
                        ed += 1;
                    }
                }
            }
            match data {
                Some(bytes) => {
                    match lookup(&overlay, &st.roots, &loc.root, &loc.segs) {
                        Existing::Dir => return Err(is_dir(&loc.url)),
                        Existing::File(prev_len) => {
                            bd += bytes.len() as isize - prev_len as isize;
                        }
                        Existing::Missing => {
                            bd += bytes.len() as isize;
                            ed += 1;
                        }
                    }
                    overlay
                        .entry(loc.root.clone())
                        .or_default()
                        .insert(loc.segs.clone(), OverlayEntry::File(bytes.len()));
                }
                None => match lookup(&overlay, &st.roots, &loc.root, &loc.segs) {
                    Existing::Dir => {}
                    Existing::File(_) => return Err(not_dir(&loc.url)),
                    Existing::Missing => {
                        overlay
                            .entry(loc.root.clone())
                            .or_default()
                            .insert(loc.segs.clone(), OverlayEntry::Dir);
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
        for (loc, data) in ops {
            let ver = data.is_some().then(|| st.next_version());
            let t = st.root_mut(&loc.root, now);
            for i in 1..loc.segs.len() {
                let p = &loc.segs[..i];
                if !t.contains_key(p) {
                    t.insert(p.to_vec(), Node::dir(now));
                }
            }
            match data {
                Some(bytes) => {
                    t.insert(loc.segs, Node::file(bytes, now, 0o644, ver.unwrap()));
                }
                None => {
                    t.entry(loc.segs).or_insert_with(|| Node::dir(now));
                }
            }
        }
        apply_delta(&mut st, &self.budget, bd, ed);
        Ok(())
    }
}

impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
        Self::FULL_CAPABILITIES
    }
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps::WITHOUT_SYMLINKS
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
    fn read(&self, url: Url, opts: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        Box::pin(async move {
            let loc = locate(&url, self.quotas)?;
            if loc.trail || loc.segs.is_empty() {
                return Err(if opts.if_match.is_some() {
                    ver_err(&url)
                } else {
                    is_dir(&url)
                });
            }
            let st = read(&self.state);
            let node = match st.get_node(&loc, &url) {
                Ok(n) => n,
                Err(e) if e.code == FsErrorCode::NotFound && opts.if_match.is_some() => {
                    return Err(ver_err(&url));
                }
                Err(e) => return Err(e),
            };
            if node.is_dir() {
                return Err(if opts.if_match.is_some() {
                    ver_err(&url)
                } else {
                    is_dir(&url)
                });
            }
            if let Some(ref exp) = opts.if_match
                && node.version != *exp
            {
                return Err(ver_err(&url));
            }
            let data = node.data.as_deref().unwrap_or(&[]);
            let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
            Ok(ReadResult {
                stream: bytes_stream(data[from as usize..to as usize].to_vec()),
                version: Some(node.version.clone()),
            })
        })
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
                    ver_err(&url)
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
                    return Err(fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"));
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
            let now = now_millis();
            let (ver, notes) = {
                let mut st = write(&self.state);
                st.root_mut(&loc.root, now);
                if let Err(e) = st.parent_ok(&loc.root, &loc.segs, &url) {
                    return Err(
                        if e.code == FsErrorCode::NotFound && opts.if_match.is_some() {
                            ver_err(&url)
                        } else {
                            e
                        },
                    );
                }
                let (created, pb, prev_mode) = {
                    let prev = st.roots.get(&loc.root).and_then(|t| t.get(&loc.segs));
                    if let Some(ref exp) = opts.if_match
                        && !matches!(prev, Some(n) if !n.is_dir() && n.version == *exp)
                    {
                        return Err(ver_err(&url));
                    }
                    if opts.exclusive && prev.is_some() {
                        return Err(exists(&url));
                    }
                    if prev.is_some_and(Node::is_dir) {
                        return Err(is_dir(&url));
                    }
                    match prev {
                        Some(p) => (false, p.bytes(), Some(p.mode)),
                        None => (true, 0, None),
                    }
                };
                let new_len = if opts.append && !created {
                    pb.saturating_add(incoming.len())
                } else {
                    incoming.len()
                };
                let ed = if created { 1isize } else { 0isize };
                let bd = new_len as isize - pb as isize;
                guards.iter_mut().for_each(BudgetGuard::release);
                check_quotas(&st, self.quotas, bd, ed, Some(new_len), &url)?;
                let mode = opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777;
                let ver = st.next_version();
                let tree = st.root_mut(&loc.root, now);
                if created && let Some(p) = tree.get_mut(&loc.segs[..loc.segs.len() - 1]) {
                    p.mtime = now;
                }
                if opts.append && !created {
                    let node = tree.get_mut(&loc.segs).unwrap();
                    node.data
                        .get_or_insert_with(Vec::new)
                        .extend_from_slice(&incoming);
                    node.mtime = now;
                    node.mode = mode;
                    node.version = ver.clone();
                } else {
                    tree.insert(
                        loc.segs.clone(),
                        Node::file(incoming, now, mode, ver.clone()),
                    );
                }
                apply_delta(&mut st, &self.budget, bd, ed);
                (ver, notify(&mut st, &loc.root, &loc.segs, &url))
            };
            emit(notes);
            Ok(WriteResult { version: Some(ver) })
        })
    }
    fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let (loc, mut st) = (locate(&url, self.quotas)?, write(&self.state));
            st.parent_ok(&loc.root, &loc.segs, &url)?;
            let mut node = st
                .roots
                .get_mut(&loc.root)
                .and_then(|t| t.remove(&loc.segs))
                .ok_or_else(|| nf(&url))?;
            let res = if loc.trail && !node.is_dir() {
                Err(not_dir(&url))
            } else {
                node.mode = mode & 0o7777;
                if !node.is_dir() {
                    node.version = st.next_version();
                }
                Ok(())
            };
            st.roots
                .get_mut(&loc.root)
                .unwrap()
                .insert(loc.segs.clone(), node);
            res?;
            let notes = notify(&mut st, &loc.root, &loc.segs, &url);
            drop(st);
            emit(notes);
            Ok(())
        })
    }
    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
            if sl.root != dl.root {
                return Err(fserr(
                    FsErrorCode::CrossesDevices,
                    &src,
                    "cross-root rename",
                ));
            }
            if sl.segs.is_empty() || dl.segs.is_empty() {
                return Err(fserr(
                    FsErrorCode::PermissionDenied,
                    &src,
                    "cannot rename root",
                ));
            }
            if sl.segs == dl.segs {
                if dl.trail && !read(&self.state).get_node(&sl, &src)?.is_dir() {
                    return Err(not_dir(&dest));
                }
                return Ok(());
            }
            if dl.segs.starts_with(&sl.segs) {
                return Err(FsError::invalid_path(Some(dest), "cannot rename into self"));
            }
            let now = now_millis();
            let notes = {
                let mut st = write(&self.state);
                st.parent_ok(&sl.root, &sl.segs, &src)?;
                st.parent_ok(&dl.root, &dl.segs, &dest)?;
                let src_dir = st.get_node(&sl, &src)?.is_dir();
                if dl.trail && !src_dir {
                    return Err(not_dir(&dest));
                }
                let mut has_dst = false;
                if let Some(tree) = st.roots.get(&dl.root)
                    && let Some(dn) = tree.get(&dl.segs)
                {
                    if dn.is_dir() != src_dir {
                        return Err(if dn.is_dir() {
                            is_dir(&dest)
                        } else {
                            not_dir(&dest)
                        });
                    }
                    if dn.is_dir() && has_children(tree, &dl.segs) {
                        return Err(fserr(
                            FsErrorCode::DirectoryNotEmpty,
                            &dest,
                            "dir not empty",
                        ));
                    }
                    has_dst = true;
                }
                let (mut bd, mut ed, mut moved_files) = (0isize, 0isize, Vec::new());
                let tree = st.roots.get_mut(&sl.root).unwrap();
                if !src_dir {
                    if has_dst && let Some(old) = tree.remove(&dl.segs) {
                        bd -= old.bytes() as isize;
                        ed -= 1;
                    }
                    if let Some(node) = tree.remove(&sl.segs) {
                        tree.insert(dl.segs.clone(), node);
                    }
                } else {
                    let keys = subtree_keys(tree, &sl.segs);
                    for k in &keys {
                        if dl.segs.len() + k.len() - sl.segs.len() > self.quotas.max_depth {
                            return Err(FsError::invalid_path(
                                Some(dest),
                                "depth exceeds max_path_depth",
                            ));
                        }
                    }
                    if has_dst && let Some(old) = tree.remove(&dl.segs) {
                        bd -= old.bytes() as isize;
                        ed -= 1;
                    }
                    for k in keys {
                        if let Some(node) = tree.remove(&k) {
                            let mut nk =
                                Vec::with_capacity(dl.segs.len() + k.len() - sl.segs.len());
                            nk.extend_from_slice(&dl.segs);
                            nk.extend_from_slice(&k[sl.segs.len()..]);
                            if !node.is_dir() {
                                moved_files.push(nk.clone());
                            }
                            tree.insert(nk, node);
                        }
                    }
                }
                if let Some(p) = tree.get_mut(&sl.segs[..sl.segs.len() - 1]) {
                    p.mtime = now;
                }
                if let Some(p) = tree.get_mut(&dl.segs[..dl.segs.len() - 1]) {
                    p.mtime = now;
                }
                apply_delta(&mut st, &self.budget, bd, ed);
                let mut n = Vec::new();
                if src_dir {
                    let root_u = Url::parse(&dl.root).unwrap();
                    for segs in moved_files {
                        if let Ok(u) = resolve_path(segs.clone(), Some(&root_u)) {
                            n.extend(notify(&mut st, &dl.root, &segs, &u));
                        }
                    }
                } else {
                    n.extend(notify(&mut st, &dl.root, &dl.segs, &dest));
                }
                n
            };
            emit(notes);
            Ok(())
        })
    }
    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let loc = locate(&url, self.quotas)?;
            if loc.segs.is_empty() {
                return Err(fserr(
                    FsErrorCode::PermissionDenied,
                    &url,
                    "cannot remove root",
                ));
            }
            let now = now_millis();
            let notes = {
                let mut st = write(&self.state);
                let dir = st.get_node(&loc, &url)?.is_dir();
                let (mut bd, mut ed, tree) = (0isize, 0isize, st.roots.get_mut(&loc.root).unwrap());
                if !dir {
                    if let Some(old) = tree.remove(&loc.segs) {
                        bd -= old.bytes() as isize;
                        ed -= 1;
                    }
                } else if !recursive {
                    if has_children(tree, &loc.segs) {
                        return Err(fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"));
                    }
                    if let Some(old) = tree.remove(&loc.segs) {
                        bd -= old.bytes() as isize;
                        ed -= 1;
                    }
                } else {
                    for k in subtree_keys(tree, &loc.segs) {
                        if let Some(old) = tree.remove(&k) {
                            bd -= old.bytes() as isize;
                            ed -= 1;
                        }
                    }
                }
                if let Some(p) = tree.get_mut(&loc.segs[..loc.segs.len() - 1]) {
                    p.mtime = now;
                }
                apply_delta(&mut st, &self.budget, bd, ed);
                notify(&mut st, &loc.root, &loc.segs, &url)
            };
            emit(notes);
            Ok(())
        })
    }
    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
            if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
                return Ok(Node::dir(now_millis()).stats());
            }
            Ok(st.get_node(&loc, &url)?.stats())
        })
    }
    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        Box::pin(async move {
            let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
            if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
                return Ok(Box::pin(stream::empty()) as DirEntryStream);
            }
            if !st.get_node(&loc, &url)?.is_dir() {
                return Err(not_dir(&url));
            }
            let tree = st.roots.get(&loc.root).unwrap();
            let depth = loc.segs.len();
            let mut entries: Vec<FsResult<DirEntry>> = Vec::new();
            let mut next_bound: Option<Vec<String>> = None;
            'scan: loop {
                let start = match next_bound.as_deref() {
                    None => Bound::Excluded(loc.segs.as_slice()),
                    Some(next) => Bound::Included(next),
                };
                for (k, n) in tree.range::<[String], _>((start, Bound::Unbounded)) {
                    if !k.starts_with(&loc.segs) {
                        break 'scan;
                    }
                    if k.len() == depth + 1 {
                        let name = k[depth].clone();
                        let is_dir = n.is_dir();
                        entries.push(Ok(DirEntry {
                            name: name.clone(),
                            entry_type: n.entry_type(),
                        }));
                        if is_dir {
                            let mut skip = Vec::with_capacity(depth + 1);
                            skip.extend_from_slice(&loc.segs);
                            skip.push(format!("{name}\0"));
                            next_bound = Some(skip);
                            continue 'scan;
                        }
                    } else {
                        let mut skip = Vec::with_capacity(depth + 1);
                        skip.extend_from_slice(&loc.segs);
                        skip.push(format!("{}\0", k[depth]));
                        next_bound = Some(skip);
                        continue 'scan;
                    }
                }
                break;
            }
            Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
        })
    }
    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let (loc, now) = (locate(&url, self.quotas)?, now_millis());
            let notes = {
                let mut st = write(&self.state);
                st.root_mut(&loc.root, now);
                if loc.segs.is_empty() {
                    return if recursive { Ok(()) } else { Err(exists(&url)) };
                }
                let mut to_add = Vec::new();
                for i in 1..=loc.segs.len() {
                    let p = &loc.segs[..i];
                    match st.roots.get(&loc.root).and_then(|t| t.get(p)) {
                        Some(n) if i == loc.segs.len() => {
                            return if recursive && n.is_dir() {
                                Ok(())
                            } else {
                                Err(exists(&url))
                            };
                        }
                        Some(n) if n.is_dir() => {}
                        Some(_) => return Err(not_dir(&url)),
                        None if i < loc.segs.len() && !recursive => return Err(nf(&url)),
                        None => to_add.push(p.to_vec()),
                    }
                }
                check_quotas(&st, self.quotas, 0, to_add.len() as isize, None, &url)?;
                let (ed, first_par) = (
                    to_add.len() as isize,
                    to_add.first().map(|p| p[..p.len() - 1].to_vec()),
                );
                let tree = st.root_mut(&loc.root, now);
                if let Some(fp) = first_par
                    && let Some(p) = tree.get_mut(&fp)
                {
                    p.mtime = now;
                }
                for p in to_add {
                    tree.insert(p, Node::dir(now));
                }
                apply_delta(&mut st, &self.budget, 0, ed);
                notify(&mut st, &loc.root, &loc.segs, &url)
            };
            emit(notes);
            Ok(())
        })
    }
}
