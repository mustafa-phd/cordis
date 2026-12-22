use crate::abi::WasmPluginAbiVersion;
use crate::host::VersionedPluginPre;
use crate::manifest::WasmConfigSchema;
use cordis_core::Blake3Hash;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;
use wasmtime::component::Component as WasmComponent;

/// Shared O(1) lazy cache cell storing a parsed guest `config-schema` for a compiled `.wasm` digest.
pub(super) type GuestSchemaCell = Arc<OnceLock<Option<Arc<WasmConfigSchema>>>>;

/// Cached pre-linked plugin component paired with its shared guest schema cell.
#[derive(Clone)]
pub(super) struct CachedPluginEntry {
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) guest_schema: GuestSchemaCell,
}

/// Compiled and pre-linked WebAssembly Component Model artifact ready for fast
/// instantiation inside one or more `cordis-core` fibers.
#[derive(Clone)]
pub struct CompiledWasmPlugin {
    pub(super) name: String,
    pub(super) digest: Blake3Hash,
    pub(super) signer_key_id: Option<Blake3Hash>,
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) guest_schema: GuestSchemaCell,
}

impl CompiledWasmPlugin {
    /// Returns the logical plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the detected WIT ABI version (`0.1.0` or `0.2.0`) of this compiled plugin.
    #[inline]
    pub fn abi_version(&self) -> WasmPluginAbiVersion {
        self.plugin_pre.abi_version()
    }

    /// Returns the 32-byte BLAKE3 digest of the compiled `.wasm` bytes.
    pub fn digest(&self) -> Blake3Hash {
        self.digest
    }

    /// Returns the BLAKE3 key ID of the trusted ML-DSA-65 signer that attested this plugin,
    /// or `None` when loaded under [`WasmTrustPolicy::AllowUnsigned`].
    pub fn signer_key_id(&self) -> Option<Blake3Hash> {
        self.signer_key_id
    }

    /// Returns the underlying compiled [`wasmtime::component::Component`].
    pub fn wasm_component(&self) -> &WasmComponent {
        self.plugin_pre.instance_pre().component()
    }

    #[doc(hidden)]
    pub fn same_pre(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.plugin_pre, &other.plugin_pre)
    }
}

struct LruNode {
    key: Blake3Hash,
    value: CachedPluginEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Zero-dependency O(1) bounded LRU cache backed by an index-based slab and `HashMap`
/// keyed by 32-byte [`Blake3Hash`] artifact digests.
pub(super) struct ComponentLruCache {
    capacity: usize,
    nodes: Vec<Option<LruNode>>,
    free_list: Vec<usize>,
    index: HashMap<Blake3Hash, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl ComponentLruCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            nodes: Vec::new(),
            free_list: Vec::new(),
            index: HashMap::new(),
            head: None,
            tail: None,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    pub(super) fn get(&mut self, key: &Blake3Hash) -> Option<CachedPluginEntry> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|node| node.value.clone())
    }

    pub(super) fn insert(
        &mut self,
        key: Blake3Hash,
        plugin_pre: Arc<VersionedPluginPre>,
    ) -> CachedPluginEntry {
        let entry = CachedPluginEntry {
            plugin_pre,
            guest_schema: Arc::new(OnceLock::new()),
        };
        if self.capacity == 0 {
            return entry;
        }
        if let Some(&idx) = self.index.get(&key) {
            self.move_to_front(idx);
            return self.nodes[idx]
                .as_ref()
                .map(|node| node.value.clone())
                .unwrap_or(entry);
        }
        if self.index.len() >= self.capacity {
            self.evict_lru();
        }
        let idx = self.alloc_slot(LruNode {
            key,
            value: entry.clone(),
            prev: None,
            next: None,
        });
        self.push_front(idx);
        self.index.insert(key, idx);
        entry
    }

    pub(super) fn remove(&mut self, key: &Blake3Hash) -> bool {
        let Some(idx) = self.index.remove(key) else {
            return false;
        };
        self.unlink(idx);
        self.nodes[idx] = None;
        self.free_list.push(idx);
        true
    }

    pub(super) fn clear(&mut self) {
        self.nodes.clear();
        self.free_list.clear();
        self.index.clear();
        self.head = None;
        self.tail = None;
    }

    fn alloc_slot(&mut self, node: LruNode) -> usize {
        if let Some(idx) = self.free_list.pop() {
            self.nodes[idx] = Some(node);
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        }
    }

    fn evict_lru(&mut self) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        self.unlink(tail_idx);
        if let Some(node) = self.nodes[tail_idx].take() {
            self.index.remove(&node.key);
        }
        self.free_list.push(tail_idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(head_idx) = old_head {
            if let Some(head_node) = self.nodes[head_idx].as_mut() {
                head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(node) => (node.prev, node.next),
            None => return,
        };
        match prev {
            Some(prev_idx) => {
                if let Some(prev_node) = self.nodes[prev_idx].as_mut() {
                    prev_node.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(next_idx) => {
                if let Some(next_node) = self.nodes[next_idx].as_mut() {
                    next_node.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = None;
        }
    }
}

pub(super) type InFlightCompileOutcome = Option<Result<CachedPluginEntry, String>>;
pub(super) type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
pub(super) type InFlightCompileReceiver = watch::Receiver<InFlightCompileOutcome>;
pub(super) type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

#[doc(hidden)]
pub struct InFlightCompileGuard {
    pub(super) map: InFlightCompileMap,
    pub(super) digest: Blake3Hash,
    pub(super) tx: InFlightCompileSender,
    pub(super) active: bool,
}

impl InFlightCompileGuard {
    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightCompileGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map
            .get(&self.digest)
            .is_some_and(|existing| existing.same_channel(&self.tx))
        {
            map.remove(&self.digest);
        }
    }
}
