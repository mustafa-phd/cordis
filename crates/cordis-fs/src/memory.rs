//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult,
  OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult, bytes_stream,
  collect_stream,
  entry::clamp_range,
  error::{ensure, fserr},
  now_millis,
  path::{MAX_LINKS, append_encoded_segments, ensure_trailing_slash, path_prefix_match},
  percent_decode_segment, resolve_path,
};
use cordis_core::lock::{read, write};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashMap, VecDeque},
  sync::{Arc, RwLock, Weak},
};
use url::Url;

const FOLLOW: (bool, bool, bool) = (true, false, false);
const NO_FOLLOW: (bool, bool, bool) = (false, false, false);
const FOLLOW_MISS: (bool, bool, bool) = (true, true, false);
const NO_FOLLOW_MISS: (bool, bool, bool) = (false, true, false);
const DEEP: (bool, bool, bool) = (true, true, true);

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

fn ready_fut<'a, T: Send + 'a>(res: FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
  Box::pin(std::future::ready(res))
}
fn err(code: FsErrorCode, u: &Url) -> FsError {
  fserr(code, u, code.to_string())
}
type Notes = Vec<(Arc<Watcher>, WatchEvent)>;

enum EntryKind {
  Dir,
  File { data: Vec<u8>, version: String },
  Symlink(String),
}
struct Entry {
  kind: EntryKind,
  mtime: i64,
  mode: u32,
}
impl Entry {
  fn dir(mtime: i64) -> Self {
    Self { kind: EntryKind::Dir, mtime, mode: 0o755 }
  }
  fn file(data: Vec<u8>, mtime: i64, mode: u32, version: String) -> Self {
    Self { kind: EntryKind::File { data, version }, mtime, mode }
  }
  fn is_dir(&self) -> bool {
    matches!(self.kind, EntryKind::Dir)
  }
  fn entry_type(&self) -> EntryType {
    match &self.kind {
      EntryKind::Dir => EntryType::Directory,
      EntryKind::File { .. } => EntryType::File,
      EntryKind::Symlink(_) => EntryType::Symlink,
    }
  }
  fn stats(&self) -> Stats {
    match &self.kind {
      EntryKind::File { data, version } => {
        Stats { entry_type: EntryType::File, size: data.len() as u64, mtime_ms: self.mtime, mode: Some(self.mode), version: Some(version.clone()), dev: None, ino: None }
      }
      _ => Stats { entry_type: self.entry_type(), size: 0, mtime_ms: self.mtime, mode: Some(self.mode), version: None, dev: None, ino: None },
    }
  }
}

struct Sub {
  id: u64,
  prefix: String,
  watcher: Weak<Watcher>,
  filter: Option<CompiledWatchFilter>,
}
struct Loc {
  root: String,
  segs: Vec<String>,
  trail: bool,
  url: Url,
}
impl Loc {
  fn key(&self) -> String {
    self.segs.join("/")
  }
  fn ev_url(&self, key: &str, is_dir: bool) -> Url {
    if !is_dir && key == self.key() { self.url.clone() } else { key_to_url(&self.root, key, is_dir).unwrap_or_else(|_| self.url.clone()) }
  }
  fn check_file(&self, has_im: bool) -> FsResult<()> {
    ensure(!self.trail && !self.segs.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &self.url, "is a directory"))
  }
}

#[derive(Default)]
struct State {
  roots: HashMap<String, HashMap<String, Entry>>,
  next_ver: u64,
  next_sub: u64,
  subs: HashMap<String, Vec<Sub>>,
}
impl State {
  fn next_version(&mut self) -> String {
    self.next_ver += 1;
    format!("v{}", self.next_ver)
  }
  fn root_mut(&mut self, root: &str, now: i64) -> &mut HashMap<String, Entry> {
    let map = self.roots.entry(root.to_owned()).or_default();
    map.entry(String::new()).or_insert_with(|| Entry::dir(now));
    map
  }
  fn touch_parent(map: &mut HashMap<String, Entry>, key: &str, now: i64) {
    let parent = key.rsplit_once('/').map_or("", |(p, _)| p);
    if let Some(p) = map.get_mut(parent) {
      p.mtime = now;
    }
  }
  fn has_children(map: &HashMap<String, Entry>, key: &str) -> bool {
    if key.is_empty() {
      return map.keys().any(|k| !k.is_empty());
    }
    let pre = format!("{key}/");
    map.keys().any(|k| k.starts_with(&pre))
  }
  fn resolve(&self, root: &str, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool)) -> FsResult<(String, bool)> {
    let Some(map) = self.roots.get(root) else {
      if segs.is_empty() {
        return Ok((String::new(), false));
      }
      return if deep_miss || (allow_miss && segs.len() == 1) { Ok((segs.join("/"), false)) } else { Err(err(FsErrorCode::NotFound, url)) };
    };
    if segs.is_empty() {
      return Ok((String::new(), map.contains_key("")));
    }
    let mut cur: Vec<String> = Vec::with_capacity(segs.len());
    let mut queue: VecDeque<String> = segs.iter().cloned().collect();
    let mut links = 0usize;
    while let Some(seg) = queue.pop_front() {
      let is_last = queue.is_empty();
      if seg == ".." {
        cur.pop();
        continue;
      }
      let cand = if cur.is_empty() { seg.clone() } else { format!("{}/{seg}", cur.join("/")) };
      match map.get(&cand) {
        Some(Entry { kind: EntryKind::Symlink(target), .. }) if !is_last || follow_leaf => {
          ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
          links += 1;
          if target.starts_with('/') {
            cur.clear();
          }
          for p in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
            queue.push_front(p.to_owned());
          }
        }
        Some(e) if !is_last && !e.is_dir() => return Err(err(FsErrorCode::NotADirectory, url)),
        Some(_) => cur.push(seg),
        None if is_last && allow_miss => {
          cur.push(seg);
          return Ok((cur.join("/"), false));
        }
        None if deep_miss => {
          cur.push(seg);
          for r in queue {
            if r == ".." {
              cur.pop();
            } else {
              cur.push(r);
            }
          }
          return Ok((cur.join("/"), false));
        }
        None => return Err(err(FsErrorCode::NotFound, url)),
      }
    }
    let key = cur.join("/");
    Ok((key.clone(), map.contains_key(&key)))
  }
}

fn key_to_url(root: &str, key: &str, trail: bool) -> FsResult<Url> {
  let mut u = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
  if !key.is_empty() {
    let segs: Vec<String> = key.split('/').map(str::to_owned).collect();
    u = append_encoded_segments(&u, &segs, trail);
  } else if trail {
    ensure_trailing_slash(&mut u);
  }
  Ok(u)
}
fn locate(url: Url) -> FsResult<Loc> {
  let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
  let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let dec = percent_decode_segment(raw, &url)?;
    ensure(!matches!(dec.as_str(), "." | "..") && !dec.contains('/'), || FsError::invalid_path(Some(url.clone()), "dot or slash segment disallowed"))?;
    segs.push(dec);
  }
  Ok(Loc { root, segs, trail, url })
}
fn notify(st: &mut State, root: &str, key: &str, url: &Url, kind: WatchEventKind) -> Notes {
  let Some(subs) = st.subs.get_mut(root) else { return Vec::new() };
  let mut out = Vec::new();
  subs.retain(|sub| {
    let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else { return false };
    if path_prefix_match(&sub.prefix, key) {
      let rel = if sub.prefix.is_empty() {
        key
      } else if key == sub.prefix {
        ""
      } else {
        &key[sub.prefix.len() + 1..]
      };
      if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, kind.is_dir())) {
        out.push((w, WatchEvent { url: url.clone(), kind }));
      }
    }
    true
  });
  if subs.is_empty() {
    st.subs.remove(root);
  }
  out
}

#[derive(Default)]
pub struct MemoryFs {
  state: Arc<RwLock<State>>,
}
impl MemoryFs {
  pub const FULL_CAPABILITIES: Capabilities = Capabilities {
    range: Some(RangeCapability::Signed),
    atomic: true,
    exclusive: true,
    conditional: ConditionalCapabilities { stat: true, read: true, write: true },
    append: true,
    local_confinement: false,
  };
  pub fn new() -> Self {
    Self::default()
  }
  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = if mount_prefix.is_empty() {
      Url::parse("memory:///").map_err(|e| FsError::invalid_path(None, e.to_string()))?
    } else if let Some(sc) = mount_prefix.strip_suffix(':') {
      Url::parse(&format!("{sc}:///")).map_err(|e| FsError::invalid_path(None, e.to_string()))?
    } else {
      let mut u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
      crate::assert_location(&u)?;
      ensure_trailing_slash(&mut u);
      u
    };
    fn visit(st: &mut State, now: i64, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) {
          let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
          crate::assert_location(&u)?;
          u
        } else {
          resolve_path(k.as_str(), Some(base))?
        };
        let loc = locate(url)?;
        let is_file = matches!(v, MemoryTree::File(_));
        {
          let map = st.root_mut(&loc.root, now);
          for i in 1..loc.segs.len() + usize::from(!is_file) {
            let dir_key = loc.segs[..i].join("/");
            match map.get(&dir_key) {
              Some(e) if e.is_dir() => {}
              Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
              None => {
                State::touch_parent(map, &dir_key, now);
                map.insert(dir_key, Entry::dir(now));
              }
            }
          }
        }
        match v {
          MemoryTree::File(data) => {
            loc.check_file(false)?;
            let key = loc.key();
            if st.roots.get(&loc.root).and_then(|m| m.get(&key)).is_some_and(Entry::is_dir) {
              return Err(err(FsErrorCode::IsADirectory, &loc.url));
            }
            let ver = st.next_version();
            let map = st.root_mut(&loc.root, now);
            State::touch_parent(map, &key, now);
            map.insert(key, Entry::file(data.clone(), now, 0o644, ver));
          }
          MemoryTree::Dir(children) => {
            let mut sub = loc.url;
            ensure_trailing_slash(&mut sub);
            visit(st, now, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    visit(&mut write(&self.state), now_millis(), tree, &base)
  }
  fn with_write<T>(&self, f: impl FnOnce(&mut State) -> FsResult<(T, Notes)>) -> FsResult<T> {
    let (val, notes) = f(&mut write(&self.state))?;
    notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
    Ok(val)
  }
  fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.state))))
  }
  fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State) -> FsResult<(T, Notes)>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| self.with_write(|st| f(loc, st))))
  }
  fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut i64, &mut u32)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = st.roots[&loc.root][&key].is_dir();
      ensure(!(loc.trail && !is_dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      let ver = (!is_dir).then(|| st.next_version());
      if let Some(entry) = st.roots.get_mut(&loc.root).and_then(|m| m.get_mut(&key)) {
        f(&mut entry.mtime, &mut entry.mode);
        if let (EntryKind::File { version, .. }, Some(v)) = (&mut entry.kind, ver) {
          *version = v;
        }
      }
      let notes = if is_dir { Vec::new() } else { notify(st, &loc.root, &key, &loc.ev_url(&key, false), WatchEventKind::Modify) };
      Ok(((), notes))
    })
  }
}

impl FsProvider for MemoryFs {
  fn capabilities(&self) -> Capabilities {
    Self::FULL_CAPABILITIES
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { hard_link: false, ..SupportedOps::ALL }
  }
  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    Some(locate(url.clone()).and_then(|loc| {
      let st = read(&self.state);
      let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
      key_to_url(&loc.root, &key, loc.trail)
    }))
  }
  fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.read_op(url, |loc, st| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW_MISS)?;
      ensure(!(loc.trail && !key.is_empty() && exists && !st.roots[&loc.root][&key].is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
      Ok(RealpathResult { url: key_to_url(&loc.root, &key, loc.trail)? })
    })
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let (loc, filter) = (locate(watcher.url().clone())?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
    let (prefix, root, state) = (loc.key(), loc.root, Arc::clone(&self.state));
    let id = {
      let mut st = write(&self.state);
      let id = st.next_sub;
      st.next_sub += 1;
      st.subs.entry(root.clone()).or_default().push(Sub { id, prefix, watcher: Arc::downgrade(&watcher), filter });
      id
    };
    watcher.emit_ready();
    Ok(Box::new(move || {
      let mut st = write(&state);
      if let Some(v) = st.subs.get_mut(&root) {
        v.retain(|s| s.id != id);
        if v.is_empty() {
          st.subs.remove(&root);
        }
      }
    }))
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    self.read_op(url, |loc, st| {
      let has_im = opts.if_match.is_some();
      loc.check_file(has_im)?;
      let (key, exists) = st
        .resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)
        .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
      let entry = exists
        .then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key)))
        .flatten()
        .ok_or_else(|| fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found"))?;
      let EntryKind::File { data, version } = &entry.kind else {
        return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"));
      };
      ensure(opts.if_match.as_ref().is_none_or(|exp| version == exp), || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
      let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
      Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(version.clone()) })
    })
  }
  fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    Box::pin(async move {
      let (loc, has_im) = (locate(url)?, opts.if_match.is_some());
      loc.check_file(has_im)?;
      let incoming = collect_stream(body).await?;
      self.with_write(|st| {
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let (key, exists) = st
          .resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS })
          .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
        ensure(!key.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"))?;
        let prev = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten();
        ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(Entry { kind: EntryKind::File { version, .. }, .. }) if version == exp)), || {
          fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch")
        })?;
        ensure(!(opts.exclusive && prev.is_some()), || err(FsErrorCode::AlreadyExists, &loc.url))?;
        ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
        let mode = opts.mode.or_else(|| prev.map(|p| p.mode)).unwrap_or(0o644) & 0o7777;
        let created = prev.is_none();
        let ver = st.next_version();
        let map = st.root_mut(&loc.root, now);
        if opts.append
          && let Some(Entry { kind: EntryKind::File { data, version }, mtime, mode: em }) = map.get_mut(&key)
        {
          data.extend_from_slice(&incoming);
          (*mtime, *em, *version) = (now, mode, ver.clone());
        } else {
          State::touch_parent(map, &key, now);
          map.insert(key.clone(), Entry::file(incoming, now, mode, ver.clone()));
        }
        let ev_u = loc.ev_url(&key, false);
        let notes = notify(st, &loc.root, &key, &ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify });
        Ok((WriteResult { version: Some(ver) }, notes))
      })
    })
  }
  fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.copy_with(src, dest, CopyOptions::default(), ctx)
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.write_op(src, |sl, st| {
      let dl = locate(dest)?;
      sl.check_file(false)?;
      dl.check_file(false)?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, FOLLOW)?;
      let Entry { kind: EntryKind::File { data, .. }, mode, .. } = s_ok.then(|| st.roots.get(&sl.root).and_then(|m| m.get(&s_key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?
      else {
        return Err(err(FsErrorCode::IsADirectory, &sl.url));
      };
      let (data, mode, len) = (data.clone(), *mode, data.len() as u64);
      let now = now_millis();
      st.root_mut(&dl.root, now);
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, if opts.force { FOLLOW_MISS } else { NO_FOLLOW_MISS })?;
      ensure(!d_key.is_empty(), || err(FsErrorCode::IsADirectory, &dl.url))?;
      let prev = d_ok.then(|| st.roots.get(&dl.root).and_then(|m| m.get(&d_key))).flatten();
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
      if !opts.force && prev.is_some() {
        return if opts.error_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, Vec::new())) };
      }
      if opts.force && sl.root == dl.root && s_key == d_key {
        return Ok((len, Vec::new()));
      }
      let created = prev.is_none();
      let ver = st.next_version();
      let map = st.root_mut(&dl.root, now);
      State::touch_parent(map, &d_key, now);
      map.insert(d_key.clone(), Entry::file(data, now, mode, ver));
      let ev_u = dl.ev_url(&d_key, false);
      Ok((len, notify(st, &dl.root, &d_key, &ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    })
  }
  fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(link, |loc, st| {
      loc.check_file(false)?;
      ensure(!target.is_empty(), || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
      ensure(!key.is_empty(), || err(FsErrorCode::IsADirectory, &loc.url))?;
      ensure(!exists, || err(FsErrorCode::AlreadyExists, &loc.url))?;
      let map = st.root_mut(&loc.root, now);
      State::touch_parent(map, &key, now);
      map.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), mtime: now, mode: 0o777 });
      Ok(((), notify(st, &loc.root, &key, &loc.url, WatchEventKind::Create)))
    })
  }
  fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    self.read_op(url, |loc, st| {
      ensure(!loc.trail, || err(FsErrorCode::NotADirectory, &loc.url))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      let entry = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      match &entry.kind {
        EntryKind::Symlink(t) => Ok(t.clone()),
        _ => Err(FsError::invalid_path(Some(loc.url.clone()), "not a symlink")),
      }
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |_, m| *m = mode & 0o7777))
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st| {
      loc.check_file(false)?;
      let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, &loc.url, "truncate length overflow"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
      ensure(matches!(st.roots[&loc.root][&key].kind, EntryKind::File { .. }), || err(FsErrorCode::IsADirectory, &loc.url))?;
      let (now, ver) = (now_millis(), st.next_version());
      if let Some(Entry { kind: EntryKind::File { data, version }, mtime, .. }) = st.roots.get_mut(&loc.root).and_then(|m| m.get_mut(&key)) {
        data.resize(new_len, 0);
        (*mtime, *version) = (now, ver);
      }
      let ev_u = loc.ev_url(&key, false);
      Ok(((), notify(st, &loc.root, &key, &ev_u, WatchEventKind::Modify)))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |mt, _| times.modified_ms.into_iter().for_each(|m| *mt = m)))
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(src, |sl, st| {
      let dl = locate(dest)?;
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW)?;
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?;
      ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let map = st.roots.get(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      let src_dir = s_ok.then(|| map.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
      ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
      if s_key == d_key {
        return Ok(((), Vec::new()));
      }
      let s_pre = format!("{s_key}/");
      ensure(!d_key.starts_with(&s_pre), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
      if let Some(dn) = d_ok.then(|| map.get(&d_key)).flatten() {
        ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
        ensure(!(dn.is_dir() && State::has_children(map, &d_key)), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
      }
      let now = now_millis();
      let map = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      map.remove(&d_key);
      let keys: Vec<String> = if src_dir { map.keys().filter(|k| *k == &s_key || k.starts_with(&s_pre)).cloned().collect() } else { vec![s_key.clone()] };
      let mut moved = Vec::with_capacity(keys.len());
      for old_k in keys {
        if let Some(entry) = map.remove(&old_k) {
          let new_k = if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) };
          moved.push((old_k, new_k.clone(), entry.is_dir()));
          map.insert(new_k, entry);
        }
      }
      State::touch_parent(map, &s_key, now);
      State::touch_parent(map, &d_key, now);
      let mut notes = Vec::new();
      for (old_k, _, is_d) in &moved {
        let u = sl.ev_url(old_k, *is_d);
        notes.extend(notify(st, &sl.root, old_k, &u, if *is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
      }
      for (_, new_k, is_d) in &moved {
        let u = dl.ev_url(new_k, *is_d);
        let kind = if *is_d {
          WatchEventKind::CreateDir
        } else if d_ok && !src_dir {
          WatchEventKind::Modify
        } else {
          WatchEventKind::Create
        };
        notes.extend(notify(st, &dl.root, new_k, &u, kind));
      }
      Ok(((), notes))
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st| {
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let map = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let dir = exists.then(|| map.get(&key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
      ensure(!(loc.trail && !dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      ensure(!(dir && !recursive && State::has_children(map, &key)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
      let pre = format!("{key}/");
      let now = now_millis();
      let map = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let mut keys: Vec<String> = if dir && recursive { map.keys().filter(|k| *k == &key || k.starts_with(&pre)).cloned().collect() } else { vec![key.clone()] };
      keys.sort_by_key(|a| std::cmp::Reverse(a.len()));
      let mut removed = Vec::with_capacity(keys.len());
      for k in keys {
        if let Some(e) = map.remove(&k) {
          removed.push((k, e.is_dir()));
        }
      }
      State::touch_parent(map, &key, now);
      let mut notes = Vec::new();
      for (k, is_d) in removed {
        let u = loc.ev_url(&k, is_d);
        notes.extend(notify(st, &loc.root, &k, &u, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
      }
      Ok(((), notes))
    })
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    self.read_op(url, |loc, st| {
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: now_millis(), mode: Some(0o755), version: None, dev: None, ino: None });
      }
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW })?;
      let entry = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      ensure(!(loc.trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
      Ok(entry.stats())
    })
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    self.read_op(url, |loc, st| {
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Box::pin(stream::empty()) as DirEntryStream);
      }
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let map = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      ensure(exists && map.get(&key).is_some_and(Entry::is_dir), || err(if exists { FsErrorCode::NotADirectory } else { FsErrorCode::NotFound }, &loc.url))?;
      let pre = if key.is_empty() { String::new() } else { format!("{key}/") };
      let entries: Vec<_> = map
        .iter()
        .filter_map(|(k, e)| {
          let rest = if pre.is_empty() { (!k.is_empty()).then_some(k.as_str())? } else { k.strip_prefix(&pre)? };
          (!rest.contains('/')).then(|| Ok(DirEntry { name: rest.to_owned(), entry_type: e.entry_type() }))
        })
        .collect();
      Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
    })
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      if loc.segs.is_empty() {
        return if recursive { Ok(((), Vec::new())) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
      }
      let created_key = if !recursive {
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
        ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let map = st.root_mut(&loc.root, now);
        State::touch_parent(map, &key, now);
        map.insert(key.clone(), Entry::dir(now));
        key
      } else {
        let mut cur: Vec<String> = Vec::with_capacity(loc.segs.len());
        let mut any_new = false;
        for (idx, seg) in loc.segs.iter().enumerate() {
          let is_last = idx + 1 == loc.segs.len();
          cur.push(seg.clone());
          let cand = cur.join("/");
          match st.roots[&loc.root].get(&cand).map(Entry::entry_type) {
            Some(EntryType::Symlink) => {
              let (res, ok) = st.resolve(&loc.root, &cur, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
              match ok.then(|| st.roots[&loc.root].get(&res)).flatten() {
                Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                Some(t) if t.is_dir() => cur = if res.is_empty() { Vec::new() } else { res.split('/').map(str::to_owned).collect() },
                Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
                None => return Err(err(FsErrorCode::AlreadyExists, &loc.url)),
              }
            }
            Some(EntryType::Directory) if is_last => return Ok(((), Vec::new())),
            Some(EntryType::Directory) => {}
            Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
            None => {
              let map = st.root_mut(&loc.root, now);
              State::touch_parent(map, &cand, now);
              map.insert(cand, Entry::dir(now));
              any_new = true;
            }
          }
        }
        if !any_new {
          return Ok(((), Vec::new()));
        }
        cur.join("/")
      };
      let ev_u = loc.ev_url(&created_key, true);
      Ok(((), notify(st, &loc.root, &created_key, &ev_u, WatchEventKind::CreateDir)))
    })
  }
}
