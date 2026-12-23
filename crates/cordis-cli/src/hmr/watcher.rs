use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cordis_core::integrity::Blake3Hash;
use cordis_core::lock::lock;
use cordis_core::{Component, Context, FiberSnapshot};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_package_wasm::{
    WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmTrustPolicy,
};
use futures_util::future::join_all;
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;

use crate::debouncer::WatchDebouncer;

use super::{
    HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path,
    is_forbidden_native_extension, is_wasm_path,
};

#[derive(Clone)]
struct Entry {
    component: Component,
    manifest: Arc<WasmPluginManifest>,
    observer: Option<WasmPluginObserver>,
    digest: Blake3Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Change {
    Wasm(PathBuf),
    WasmSig(PathBuf),
    Css(PathBuf, String),
}

type Binding = (Arc<Watcher>, Box<dyn FnOnce() + Send>);

type DebounceSlot = (mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>);

struct Inner {
    ctx: Context,
    loader: WasmPluginLoader,
    config: HmrConfig,
    plugins: Mutex<HashMap<PathBuf, Entry>>,
    reload_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<HmrEventEnvelope>,
    next_seq: AtomicU64,
    watches: Mutex<Vec<Binding>>,
    debounce: Mutex<Option<DebounceSlot>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl Inner {
    fn dispose(&self) {
        for (w, unsub) in std::mem::take(&mut *lock(&self.watches)) {
            unsub();
            w.dispose();
        }
        if let Some((_, _, t)) = lock(&self.debounce).take() {
            t.abort();
        }
    }
}

#[derive(Clone)]
pub struct WasmHmr {
    inner: Arc<Inner>,
}

impl WasmHmr {
    pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
        let (events_tx, _) = broadcast::channel(64);
        Self {
            inner: Arc::new(Inner {
                ctx,
                loader,
                config,
                plugins: Mutex::new(HashMap::new()),
                reload_lock: AsyncMutex::new(()),
                events_tx,
                next_seq: AtomicU64::new(0),
                watches: Mutex::new(Vec::new()),
                debounce: Mutex::new(None),
            }),
        }
    }

    pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
        Self::new(ctx, loader, HmrConfig::default())
    }

    pub fn dispose(&self) {
        self.inner.dispose();
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
        self.inner.events_tx.subscribe()
    }

    pub fn latest_seq(&self) -> u64 {
        self.inner.next_seq.load(Ordering::Relaxed)
    }

    pub fn register(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<PathBuf, HmrError> {
        let p = path.as_ref();
        let s = p.to_string_lossy();
        if is_forbidden_native_extension(&s) {
            return Err(HmrError::ForbiddenNativeExtension(p.to_path_buf()));
        }
        if !is_wasm_path(&s) {
            return Err(HmrError::Invalid(format!("only .wasm: {}", p.display())));
        }
        let l = &self.inner.loader;
        manifest.validate().map_err(HmrError::WasmHost)?;
        l.resolve_manifest_limits(&manifest)
            .map_err(HmrError::WasmHost)?;
        l.resolve_manifest_fs_scope(&manifest)
            .map_err(HmrError::WasmHost)?;
        let mut map = lock(&self.inner.plugins);
        let key = map
            .get_key_value(p)
            .map_or_else(|| canon(p), |(k, _)| k.clone());
        map.insert(
            key.clone(),
            Entry {
                component,
                manifest: Arc::new(manifest),
                observer,
                digest: Blake3Hash::ZERO,
            },
        );
        Ok(key)
    }

    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let p = path.as_ref();
        let mut m = lock(&self.inner.plugins);
        m.remove(p).is_some() || m.remove(&canon(p)).is_some()
    }

    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        self.find(path.as_ref()).map(|(_, e)| e.component)
    }

    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        self.find(path.as_ref()).and_then(|(_, e)| e.observer)
    }

    fn find(&self, p: &Path) -> Option<(PathBuf, Entry)> {
        let m = lock(&self.inner.plugins);
        m.get_key_value(p)
            .or_else(|| m.get_key_value(&canon(p)))
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let env = HmrEventEnvelope {
            seq,
            timestamp_ms: now_ms(),
            event,
        };
        let _ = self.inner.events_tx.send(env.clone());
        env
    }

    pub fn publish_custom_event(
        &self,
        event: impl Into<String>,
        payload: impl Into<String>,
    ) -> Result<HmrEventEnvelope, HmrError> {
        let (event, payload) = (event.into(), payload.into());
        let ok = !event.is_empty()
            && event.len() <= 128
            && event
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
        if !ok || payload.len() > 64 * 1024 {
            return Err(HmrError::Invalid(format!(
                "invalid custom event: {event:?}"
            )));
        }
        Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
    }

    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        let input = dir.into();
        let root = fs
            .resolve(input.clone())
            .ok()
            .filter(|u| u.scheme() == "file")
            .and_then(|u| u.to_file_path().ok())
            .map(|p| canon(&p));
        let opts = WatchOptions {
            filter: Some(WatchFilter::Patterns(vec![
                "**/*.wasm".into(),
                "**/*.wasm.sig".into(),
                "**/*.wasm.SIG".into(),
                "**/*.css".into(),
            ])),
            ..Default::default()
        };
        let watcher = fs.watch(input, opts).map_err(HmrError::Fs)?;
        let (tx, overflow) = {
            let mut slot = lock(&self.inner.debounce);
            match slot.as_ref() {
                Some((tx, ov, t)) if !t.is_finished() && !tx.is_closed() => {
                    (tx.clone(), Arc::clone(ov))
                }
                _ => {
                    let cap = self.inner.config.channel_capacity.max(1);
                    let (tx, rx) = mpsc::channel(cap);
                    let ov = Arc::new(AtomicBool::new(false));
                    let t = tokio::spawn(debounce_loop(
                        Arc::downgrade(&self.inner),
                        rx,
                        Arc::clone(&ov),
                        self.inner.config.clone(),
                    ));
                    *slot = Some((tx.clone(), Arc::clone(&ov), t));
                    (tx, ov)
                }
            }
        };
        let weak = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            let Some(inner) = weak.upgrade() else { return };
            if url.scheme() != "file" {
                WasmHmr { inner }.publish_event(ReloadEvent::Skipped {
                    path: url.to_string(),
                    reason: "non-file:// URL".into(),
                });
                return;
            }
            let Ok(mut p) = url.to_file_path() else {
                return;
            };
            let mut is_sig = false;
            if let Some(stem) = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".sig").or_else(|| n.strip_suffix(".SIG")))
                .filter(|s| is_wasm_path(s))
            {
                p = p.with_file_name(stem);
                is_sig = true;
            }
            let c = canon(&p);
            let ch = if is_css_path(&c.to_string_lossy()) {
                let rel = root
                    .as_deref()
                    .and_then(|r| c.strip_prefix(r).ok())
                    .unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
                let href = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
                Change::Css(c, href)
            } else if is_sig {
                Change::WasmSig(c)
            } else {
                Change::Wasm(c)
            };
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ch) {
                overflow.store(true, Ordering::Release);
            }
        });
        lock(&self.inner.watches).push((Arc::clone(&watcher), unsub));
        Ok(watcher)
    }

    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _g = self.inner.reload_lock.lock().await;
        let ev = self.reload_one(path.as_ref(), false).await;
        self.publish_event(ev).event
    }

    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _g = self.inner.reload_lock.lock().await;
        let targets = if paths.is_empty() {
            let mut ks: Vec<_> = lock(&self.inner.plugins).keys().cloned().collect();
            ks.sort();
            ks
        } else {
            paths.iter().map(PathBuf::from).collect()
        };
        let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(targets.len()));
        for raw in targets {
            let ev = if !seen.insert(canon(&raw)) {
                ReloadEvent::Skipped {
                    path: raw.to_string_lossy().into_owned(),
                    reason: "duplicate".into(),
                }
            } else {
                self.reload_one(&raw, false).await
            };
            out.push(self.publish_event(ev).event);
        }
        out
    }

    async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
        let s = raw.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&s) || !is_wasm_path(&s) {
            return ReloadEvent::Skipped {
                path: s,
                reason: "non-.wasm or forbidden ext".into(),
            };
        }
        let Some((key, e)) = self.find(raw) else {
            return ReloadEvent::Skipped {
                path: s,
                reason: "not registered".into(),
            };
        };
        let pstr = key.to_string_lossy().into_owned();
        let n = e.manifest.name.trim();
        let name = if n.is_empty() { "wasm-plugin" } else { n }.to_owned();
        let err = |phase, message, fiber_ids| ReloadEvent::Failed {
            path: pstr.clone(),
            error: ReloadError {
                phase,
                plugin_name: name.clone(),
                path: pstr.clone(),
                message,
                fiber_ids,
            },
        };
        let (loader, comps) = (&self.inner.loader, self.inner.ctx.components());
        let skip = (skip_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
        let comp =
            if e.manifest.signature.is_none() && loader.trust_policy() == WasmTrustPolicy::Strict {
                match loader.compile_file_async(&key).await {
                    Ok(c) if skip.is_some_and(|d| d == c.digest()) => {
                        return ReloadEvent::Skipped {
                            path: pstr,
                            reason: "artifact digest unchanged".into(),
                        };
                    }
                    Ok(c) => c,
                    Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
                }
            } else {
                match loader
                    .compile_file_with_manifest_if_changed_async(&key, &e.manifest, skip)
                    .await
                {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        return ReloadEvent::Skipped {
                            path: pstr,
                            reason: "artifact digest unchanged".into(),
                        };
                    }
                    Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
                }
            };
        let digest = comp.digest();
        let obs = e.observer.as_ref().map(|_| WasmPluginObserver::new());
        let new_comp = match loader.into_component_with_manifest(comp, &e.manifest, obs.clone()) {
            Ok(nc) => nc,
            Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
        };
        if let Err(er) = comps.try_replace(&e.component, new_comp.clone()) {
            return err(ReloadErrorPhase::Compile, er.to_string(), vec![]);
        }
        let fibers = comps.get(&new_comp).map(|r| r.fibers()).unwrap_or_default();
        let snaps = join_all(fibers.iter().map(|f| f.settle())).await;
        let (mut ids, mut msgs) = (Vec::new(), Vec::new());
        for (f, s) in fibers.iter().zip(snaps) {
            if !matches!(s, FiberSnapshot::Active) {
                ids.push(f.id());
                msgs.push(format!("fiber #{}: {s:?}", f.id()));
            }
        }
        if !ids.is_empty() {
            let rest = comps.replace(&new_comp, e.component);
            let _ = join_all(rest.iter().map(|f| f.settle())).await;
            return err(ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
        }
        if let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
            (slot.component, slot.observer, slot.digest) = (new_comp, obs, digest);
        }
        ReloadEvent::Reloaded {
            path: pstr,
            plugin_name: name,
            replaced_fibers: fibers.len(),
        }
    }
}

async fn debounce_loop(
    hmr: Weak<Inner>,
    mut rx: mpsc::Receiver<Change>,
    overflow: Arc<AtomicBool>,
    cfg: HmrConfig,
) {
    let mut deb = WatchDebouncer::with_limits(cfg.debounce, cfg.max_wait, cfg.max_pending);
    loop {
        tokio::select! {
            biased;
            _ = async {
                if let Some(dl) = deb.deadline() {
                    tokio::time::sleep_until(dl.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let now = Instant::now();
                if overflow.swap(false, Ordering::AcqRel) {
                    deb.mark_overflow(now);
                }
                if let Some(batch) = deb.drain_ready(now) {
                    let Some(inner) = hmr.upgrade() else { return };
                    let h = WasmHmr { inner };
                    let _g = h.inner.reload_lock.lock().await;
                    if batch.overflowed || overflow.swap(false, Ordering::AcqRel) {
                        h.publish_event(ReloadEvent::FullReload {
                            reason: "watch queue overflow".into(),
                        });
                        let mut keys: Vec<PathBuf> =
                            lock(&h.inner.plugins).keys().cloned().collect();
                        keys.sort();
                        for p in keys {
                            let ev = h.reload_one(&p, false).await;
                            h.publish_event(ev);
                        }
                    } else {
                        for ch in batch.items {
                            let ev = match ch {
                                Change::Wasm(p) => h.reload_one(&p, true).await,
                                Change::WasmSig(p) => h.reload_one(&p, false).await,
                                Change::Css(p, href) => ReloadEvent::CssUpdated {
                                    path: p.to_string_lossy().into_owned(),
                                    href,
                                    timestamp_ms: now_ms(),
                                },
                            };
                            h.publish_event(ev);
                        }
                    }
                }
            }
            maybe_ch = rx.recv() => {
                match maybe_ch {
                    Some(ch) => {
                        let now = Instant::now();
                        deb.push(ch, now);
                        if overflow.swap(false, Ordering::AcqRel) {
                            deb.mark_overflow(now);
                        }
                    }
                    None => break,
                }
            }
        }
    }
}

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
