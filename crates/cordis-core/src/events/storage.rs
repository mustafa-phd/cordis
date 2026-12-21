use crate::context::{Context, ContextFilter};
use crate::error::CoreError;
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{read, write};
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use super::mode::EventKey;
use super::options::EventOptions;

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

pub(super) type SyncCallback =
    Arc<dyn Fn(&dyn Any) -> Result<Box<dyn Any + Send + Sync>, CoreError> + Send + Sync>;

pub(super) type AsyncCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

pub(super) type CascadeNextFn<'a> =
    &'a mut dyn FnMut() -> Result<Box<dyn Any + Send + Sync>, CoreError>;
pub(super) type CascadeCallback = Arc<
    dyn Fn(&dyn Any, CascadeNextFn<'_>) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;
pub(super) type CascadeSignalCallback = Arc<
    dyn Fn(
            &dyn Any,
            Option<&AbortSignal>,
            CascadeNextFn<'_>,
        ) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;

pub(super) type AsyncCascadeNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>> + Send + Sync,
>;
pub(super) type AsyncCascadeCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
            AsyncCascadeNext,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;
pub(super) type AsyncCascadeSignalCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
            Option<AbortSignal>,
            AsyncCascadeNext,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

pub(super) type MapCallback = Arc<
    dyn Fn(Box<dyn Any + Send + Sync>) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;

pub(super) type MapAsyncCallback = Arc<
    dyn Fn(
            Box<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

pub(super) type RawCallback = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;

pub(super) type TypedSyncFn<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
pub(super) type TypedAsyncFn<P, O> =
    Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;

pub(super) struct SyncHook {
    pub(super) erased: SyncCallback,
    pub(super) typed: Arc<dyn Any + Send + Sync>,
    pub(super) payload_type: TypeId,
    pub(super) output_type: TypeId,
}

pub(super) struct AsyncHook {
    pub(super) erased: AsyncCallback,
    pub(super) typed: Arc<dyn Any + Send + Sync>,
    pub(super) payload_type: TypeId,
    pub(super) output_type: TypeId,
}

pub(super) struct TypedSyncEntry<P, O> {
    pub(super) hook: Arc<HookEntry>,
    pub(super) callback: TypedSyncFn<P, O>,
}

pub(super) struct TypedSyncSnapshot<P, O> {
    pub(super) entries: Arc<[TypedSyncEntry<P, O>]>,
}

pub(super) enum TypedAsyncItem<P, O> {
    Sync(TypedSyncFn<P, O>),
    Async(TypedAsyncFn<P, O>),
}

pub(super) struct TypedAsyncEntry<P, O> {
    pub(super) hook: Arc<HookEntry>,
    pub(super) callback: TypedAsyncItem<P, O>,
}

pub(super) struct TypedAsyncSnapshot<P, O> {
    pub(super) entries: Arc<[TypedAsyncEntry<P, O>]>,
    pub(super) has_async: bool,
}

pub(super) type TypedSyncSnapshotLookup<E> =
    Result<Arc<TypedSyncSnapshot<<E as EventKey>::Payload, <E as EventKey>::Output>>, HookSnapshot>;
pub(super) type TypedAsyncSnapshotLookup<E> = Result<
    Arc<TypedAsyncSnapshot<<E as EventKey>::Payload, <E as EventKey>::Output>>,
    HookSnapshot,
>;

pub(super) enum HookCallback {
    Sync(SyncHook),
    Async(AsyncHook),
    Cascade(CascadeCallback),
    CascadeWithSignal(CascadeSignalCallback),
    CascadeAsync(AsyncCascadeCallback),
    CascadeAsyncWithSignal(AsyncCascadeSignalCallback),
    Map(MapCallback),
    MapAsync(MapAsyncCallback),
    Raw(RawCallback),
}

impl HookCallback {
    pub(super) const fn kind_name(&self) -> &'static str {
        match self {
            Self::Sync(_) => "sync",
            Self::Async(_) => "async",
            Self::Cascade(_) | Self::CascadeWithSignal(_) => "cascade",
            Self::CascadeAsync(_) | Self::CascadeAsyncWithSignal(_) => "cascade_async",
            Self::Map(_) => "map",
            Self::MapAsync(_) => "map_async",
            Self::Raw(_) => "raw",
        }
    }

    pub(super) const fn is_raw(&self) -> bool {
        matches!(self, Self::Raw(_))
    }
}

type EventEncodeFn = fn(&dyn Any) -> Result<Vec<u8>, CoreError>;
type EventDecodeFn = fn(&[u8]) -> Result<Arc<dyn Any + Send + Sync>, CoreError>;

#[derive(Clone, Copy)]
struct EventCodec {
    encode: EventEncodeFn,
    decode: EventDecodeFn,
}

fn encode_any_postcard<E>(payload: &dyn Any) -> Result<Vec<u8>, CoreError>
where
    E: EventKey,
    E::Payload: Serialize,
{
    let typed = payload
        .downcast_ref::<E::Payload>()
        .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
    crate::codec::encode_postcard(typed).map_err(|err| {
        CoreError::custom(format!("event {:?} postcard encode error: {err}", E::NAME))
    })
}

fn decode_any_postcard<E>(bytes: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, CoreError>
where
    E: EventKey,
    E::Payload: DeserializeOwned,
{
    let typed: E::Payload = crate::codec::decode_postcard(bytes).map_err(|err| {
        CoreError::custom(format!("event {:?} postcard decode error: {err}", E::NAME))
    })?;
    Ok(Arc::new(typed))
}

pub(super) fn incompatible_listener_message(
    event_name: &str,
    dispatch_mode: &str,
    callback: &HookCallback,
) -> String {
    format!(
        "event {event_name:?} dispatched in {dispatch_mode} mode encountered incompatible {} listener",
        callback.kind_name()
    )
}

#[cold]
#[inline(never)]
pub(super) fn event_type_mismatch<T>(event_name: &'static str, role: &'static str) -> CoreError {
    CoreError::custom(format!(
        "event \"{event_name}\" {role} does not match expected type `{}`",
        std::any::type_name::<T>()
    ))
}

pub(super) fn is_once_skip(err: &CoreError) -> bool {
    matches!(err, CoreError::Custom(msg) if msg == "__cordis_once_skip__")
}

pub(super) struct HookEntry {
    pub(super) id: u64,
    pub(super) ctx: Context,
    pub(super) options: EventOptions,
    pub(super) removed: AtomicBool,
    pub(super) callback: HookCallback,
}

#[derive(Clone)]
pub(super) struct HookSnapshot {
    pub(super) entries: Arc<[Arc<HookEntry>]>,
    pub(super) raw_count: usize,
    pub(super) typed_count: usize,
}

struct HookBucket {
    entries: BTreeMap<i64, Arc<HookEntry>>,
    index: HashMap<u64, i64>,
    next_prepend_key: i64,
    next_append_key: i64,
    raw_count: usize,
    typed_count: usize,
    snapshot: Option<HookSnapshot>,
    typed_sync_snapshots: HashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
    typed_async_snapshots: HashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
}

impl HookBucket {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            index: HashMap::new(),
            next_prepend_key: -1,
            next_append_key: 1,
            raw_count: 0,
            typed_count: 0,
            snapshot: None,
            typed_sync_snapshots: HashMap::new(),
            typed_async_snapshots: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn insert(&mut self, entry: Arc<HookEntry>, prepend: bool) {
        let key = if prepend {
            let k = self.next_prepend_key;
            self.next_prepend_key -= 1;
            k
        } else {
            let k = self.next_append_key;
            self.next_append_key += 1;
            k
        };
        let id = entry.id;
        if entry.callback.is_raw() {
            self.raw_count += 1;
        } else {
            self.typed_count += 1;
        }
        self.entries.insert(key, entry);
        self.index.insert(id, key);
        self.snapshot = None;
        self.typed_sync_snapshots.clear();
        self.typed_async_snapshots.clear();
    }

    fn remove(&mut self, id: u64) {
        if let Some(key) = self.index.remove(&id) {
            if let Some(entry) = self.entries.remove(&key) {
                if entry.callback.is_raw() {
                    self.raw_count = self.raw_count.saturating_sub(1);
                } else {
                    self.typed_count = self.typed_count.saturating_sub(1);
                }
            }
            self.snapshot = None;
            self.typed_sync_snapshots.clear();
            self.typed_async_snapshots.clear();
        }
    }

    fn get_or_build_snapshot(&mut self) -> HookSnapshot {
        if let Some(snap) = &self.snapshot {
            return snap.clone();
        }
        let entries: Arc<[Arc<HookEntry>]> = self.entries.values().cloned().collect();
        let snap = HookSnapshot {
            entries,
            raw_count: self.raw_count,
            typed_count: self.typed_count,
        };
        self.snapshot = Some(snap.clone());
        snap
    }

    fn try_get_or_build_typed_sync<P: 'static, O: 'static>(
        &mut self,
    ) -> Option<Arc<TypedSyncSnapshot<P, O>>> {
        if self.raw_count > 0 {
            return None;
        }
        let key = (TypeId::of::<P>(), TypeId::of::<O>());
        if let Some(cached) = self.typed_sync_snapshots.get(&key) {
            return Arc::clone(cached)
                .downcast::<TypedSyncSnapshot<P, O>>()
                .ok();
        }
        let mut items = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            let HookCallback::Sync(sync_hook) = &entry.callback else {
                return None;
            };
            if sync_hook.payload_type != key.0 || sync_hook.output_type != key.1 {
                return None;
            }
            let cb = sync_hook.typed.downcast_ref::<TypedSyncFn<P, O>>()?;
            items.push(TypedSyncEntry {
                hook: Arc::clone(entry),
                callback: Arc::clone(cb),
            });
        }
        let snap = Arc::new(TypedSyncSnapshot {
            entries: Arc::from(items),
        });
        self.typed_sync_snapshots
            .insert(key, Arc::clone(&snap) as Arc<dyn Any + Send + Sync>);
        Some(snap)
    }

    fn try_get_or_build_typed_async<P: 'static, O: 'static>(
        &mut self,
    ) -> Option<Arc<TypedAsyncSnapshot<P, O>>> {
        if self.raw_count > 0 {
            return None;
        }
        let key = (TypeId::of::<P>(), TypeId::of::<O>());
        if let Some(cached) = self.typed_async_snapshots.get(&key) {
            return Arc::clone(cached)
                .downcast::<TypedAsyncSnapshot<P, O>>()
                .ok();
        }
        let mut items = Vec::with_capacity(self.entries.len());
        let mut has_async = false;
        for entry in self.entries.values() {
            match &entry.callback {
                HookCallback::Sync(sync_hook) => {
                    if sync_hook.payload_type != key.0 || sync_hook.output_type != key.1 {
                        return None;
                    }
                    let cb = sync_hook.typed.downcast_ref::<TypedSyncFn<P, O>>()?;
                    items.push(TypedAsyncEntry {
                        hook: Arc::clone(entry),
                        callback: TypedAsyncItem::Sync(Arc::clone(cb)),
                    });
                }
                HookCallback::Async(async_hook) => {
                    if async_hook.payload_type != key.0 || async_hook.output_type != key.1 {
                        return None;
                    }
                    let cb = async_hook.typed.downcast_ref::<TypedAsyncFn<P, O>>()?;
                    has_async = true;
                    items.push(TypedAsyncEntry {
                        hook: Arc::clone(entry),
                        callback: TypedAsyncItem::Async(Arc::clone(cb)),
                    });
                }
                _ => return None,
            }
        }
        let snap = Arc::new(TypedAsyncSnapshot {
            entries: Arc::from(items),
            has_async,
        });
        self.typed_async_snapshots
            .insert(key, Arc::clone(&snap) as Arc<dyn Any + Send + Sync>);
        Some(snap)
    }
}

#[inline]
pub(super) fn hook_matches<F>(
    hook: &HookEntry,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&F>,
) -> bool
where
    F: Fn(&Context) -> bool + ?Sized,
{
    if hook.removed.load(Ordering::Acquire) {
        return false;
    }
    if hook.options.global {
        return true;
    }
    if let Some(f) = custom_filter
        && !f(&hook.ctx)
    {
        return false;
    }
    if let Some(f) = source_filter
        && !f(&hook.ctx)
    {
        return false;
    }
    true
}

pub(crate) struct EventEmitterInner {
    label: String,
    hooks: RwLock<HashMap<String, HookBucket>>,
    codecs: RwLock<HashMap<String, EventCodec>>,
}

impl EventEmitterInner {
    pub(crate) fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hooks: RwLock::new(HashMap::new()),
            codecs: RwLock::new(HashMap::new()),
        }
    }

    pub(super) fn register_codec<E>(&self)
    where
        E: EventKey,
        E::Payload: Serialize + DeserializeOwned,
    {
        write(&self.codecs).insert(
            E::NAME.to_owned(),
            EventCodec {
                encode: encode_any_postcard::<E>,
                decode: decode_any_postcard::<E>,
            },
        );
    }

    pub(super) fn has_codec(&self, name: &str) -> bool {
        read(&self.codecs).contains_key(name)
    }

    pub(super) fn encode_for_raw(
        &self,
        name: &str,
        snap: &HookSnapshot,
        payload: &dyn Any,
    ) -> Result<Option<Arc<[u8]>>, CoreError> {
        if snap.raw_count == 0 {
            return Ok(None);
        }
        let codec = read(&self.codecs).get(name).copied();
        match codec {
            Some(c) => Ok(Some(Arc::from((c.encode)(payload)?))),
            None => Ok(None),
        }
    }

    pub(super) fn decode_for_typed(
        &self,
        name: &str,
        snap: &HookSnapshot,
        bytes: &[u8],
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, CoreError> {
        if snap.typed_count == 0 {
            return Ok(None);
        }
        let codec = read(&self.codecs).get(name).copied();
        match codec {
            Some(c) => Ok(Some((c.decode)(bytes)?)),
            None => Ok(None),
        }
    }

    pub(crate) fn has_hooks(&self, name: &str) -> bool {
        let hooks = read(&self.hooks);
        hooks.get(name).is_some_and(|bucket| !bucket.is_empty())
    }

    pub(crate) fn bucket_count(&self, name: &str) -> usize {
        let hooks = read(&self.hooks);
        hooks.get(name).map_or(0, HookBucket::len)
    }

    pub(crate) fn has_bucket(&self, name: &str) -> bool {
        let hooks = read(&self.hooks);
        hooks.contains_key(name)
    }

    pub(super) fn snapshot_hooks(&self, name: &str) -> Option<HookSnapshot> {
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(name)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(snap.clone());
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(name)?;
        Some(bucket.get_or_build_snapshot())
    }

    #[inline]
    pub(super) fn snapshot_typed_sync<E: EventKey>(&self) -> Option<TypedSyncSnapshotLookup<E>> {
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(E::NAME)?;
            if let Some(cached) = bucket.typed_sync_snapshots.get(&key)
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedSyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if bucket.raw_count > 0
                && let Some(snap) = &bucket.snapshot
            {
                return Some(Err(snap.clone()));
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(E::NAME)?;
        if let Some(typed) = bucket.try_get_or_build_typed_sync::<E::Payload, E::Output>() {
            return Some(Ok(typed));
        }
        Some(Err(bucket.get_or_build_snapshot()))
    }

    #[inline]
    pub(super) fn snapshot_typed_async<E: EventKey>(&self) -> Option<TypedAsyncSnapshotLookup<E>> {
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(E::NAME)?;
            if let Some(cached) = bucket.typed_async_snapshots.get(&key)
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedAsyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if bucket.raw_count > 0
                && let Some(snap) = &bucket.snapshot
            {
                return Some(Err(snap.clone()));
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(E::NAME)?;
        if let Some(typed) = bucket.try_get_or_build_typed_async::<E::Payload, E::Output>() {
            return Some(Ok(typed));
        }
        Some(Err(bucket.get_or_build_snapshot()))
    }

    fn unregister(&self, name: &str, hook: &Arc<HookEntry>) {
        hook.removed.store(true, Ordering::Release);
        let mut hooks = write(&self.hooks);
        if let Some(bucket) = hooks.get_mut(name) {
            bucket.remove(hook.id);
            if bucket.is_empty() {
                hooks.remove(name);
            }
        }
    }

    pub(super) fn register_entry(
        self: &Arc<Self>,
        ctx: &Context,
        name: &str,
        options: EventOptions,
        callback: HookCallback,
    ) -> Result<Disposable, CoreError> {
        let owner = ctx.use_site();
        owner
            .fiber()
            .assert_running_generation(owner.generation())?;
        let label = format!("{}.on({name:?})", self.label);
        let name_owned = name.to_owned();
        let inner = Arc::clone(self);
        let owner_for_check = owner.clone();
        owner_for_check.fiber().effect_in_context(
            &owner_for_check,
            move || {
                let entry = Arc::new(HookEntry {
                    id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
                    ctx: owner.clone(),
                    options,
                    removed: AtomicBool::new(false),
                    callback,
                });
                {
                    let mut hooks = write(&inner.hooks);
                    let bucket = hooks
                        .entry(name_owned.clone())
                        .or_insert_with(HookBucket::new);
                    bucket.insert(Arc::clone(&entry), options.prepend);
                }
                let inner_dispose = Arc::clone(&inner);
                let name_dispose = name_owned.clone();
                Ok(EffectOutput::sync(move || {
                    inner_dispose.unregister(&name_dispose, &entry);
                    Ok(())
                }))
            },
            Some(&label),
        )
    }
}
