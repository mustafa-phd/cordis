use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash};

use crate::error::{SourceSpan, TemplateError};

use super::compiler::Compiler;
use super::lexer::Lexer;
use super::types::{BytecodeChunk, VmLimits};

/// Normalizes frontmatter source (CRLF -> LF, trimmed outer whitespace) for stable BLAKE3 hashing.
pub fn normalize_frontmatter(source: &str) -> String {
    let trimmed = source.trim();
    if !trimmed.contains('\r') {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push('\n');
                i += 2;
            } else {
                out.push('\n');
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\r' {
                i += 1;
            }
            out.push_str(&trimmed[start..i]);
        }
    }
    out
}

/// Domain separator for BLAKE3 frontmatter bytecode cache keys binding normalized source
/// and prebound local names.
pub const FRONTMATTER_CACHE_KEY_DOMAIN: &[u8] = b"cordis-template-frontmatter-v1";

/// Computes the BLAKE3 digest of normalized frontmatter source.
///
/// Matches the cache key used by [`BytecodeCache::get_or_compile`] and [`BytecodeCache::get`]
/// for frontmatter compiled without prebound locals.
pub fn hash_frontmatter(source: &str) -> Blake3Hash {
    compute_frontmatter_cache_key(source, &[])
}

/// Default maximum number of compiled frontmatter bytecode chunks retained by [`BytecodeCache`].
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 1024;

struct BytecodeCacheState {
    entries: HashMap<Blake3Hash, Arc<BytecodeChunk>>,
    order: VecDeque<Blake3Hash>,
    max_entries: usize,
}

impl BytecodeCacheState {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn evict_to(&mut self, target_len: usize) {
        while self.entries.len() > target_len {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn insert(&mut self, key: Blake3Hash, chunk: Arc<BytecodeChunk>) -> Arc<BytecodeChunk> {
        if let Some(existing) = self.entries.get(&key) {
            return Arc::clone(existing);
        }
        self.evict_to(self.max_entries.saturating_sub(1));
        self.entries.insert(key, Arc::clone(&chunk));
        self.order.push_back(key);
        chunk
    }
}

/// Bounded O(1) compiled frontmatter bytecode cache keyed by `Blake3Hash` with FIFO eviction.
pub struct BytecodeCache {
    state: RwLock<BytecodeCacheState>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for BytecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BytecodeCache {
    /// Creates an empty [`BytecodeCache`] bounded by [`DEFAULT_BYTECODE_CACHE_CAPACITY`].
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_BYTECODE_CACHE_CAPACITY)
    }

    /// Creates an empty [`BytecodeCache`] with an explicit FIFO capacity bound.
    ///
    /// Values less than `1` are clamped to `1` so the most recently compiled chunk can be stored.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BytecodeCacheState::new(max_entries)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns the configured maximum entry capacity.
    pub fn max_entries(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .max_entries
    }

    /// Updates the maximum entry capacity (clamped to `>= 1`) and immediately evicts
    /// oldest FIFO entries if the current length exceeds the new bound.
    pub fn set_max_entries(&self, max_entries: usize) {
        let cap = max_entries.max(1);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.max_entries = cap;
        guard.evict_to(cap);
    }

    /// Returns a cached [`BytecodeChunk`] in O(1) time, or compiles and caches it on a miss.
    pub fn get_or_compile(
        &self,
        source: &str,
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        self.get_or_compile_with_prebound(source, &[], limits)
    }

    /// Returns a cached [`BytecodeChunk`] (keyed by source + prebound local names) or compiles it.
    pub fn get_or_compile_with_prebound(
        &self,
        source: &str,
        prebound_locals: &[String],
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        let key = compute_frontmatter_cache_key(source, prebound_locals);
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = guard.entries.get(&key) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(chunk));
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let mut compiled = compile_frontmatter_with_prebound(source, prebound_locals, limits)?;
        compiled.hash = key;
        let arc = Arc::new(compiled);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        Ok(guard.insert(key, arc))
    }

    /// Looks up a compiled chunk by its exact [`Blake3Hash`] in O(1) time.
    pub fn get(&self, hash: &Blake3Hash) -> Option<Arc<BytecodeChunk>> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.get(hash).cloned()
    }

    /// Returns the number of cached bytecode chunks.
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Returns `true` if no bytecode chunks are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total cache hits recorded.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total cache misses recorded.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

pub(crate) fn compute_frontmatter_cache_key(
    source: &str,
    prebound_locals: &[String],
) -> Blake3Hash {
    let normalized = normalize_frontmatter(source);
    let mut hasher = Blake3Hasher::new();
    hasher.update(FRONTMATTER_CACHE_KEY_DOMAIN);
    hasher.update(&[0u8]);
    hasher.update_len_prefixed(normalized.as_bytes());
    hasher.update(&(prebound_locals.len() as u64).to_le_bytes());
    for name in prebound_locals {
        hasher.update_len_prefixed(name.as_bytes());
    }
    hasher.finalize()
}

/// Compiles a frontmatter source block into a [`BytecodeChunk`].
pub fn compile_frontmatter(
    source: &str,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    compile_frontmatter_with_prebound(source, &[], limits)
}

/// Compiles a frontmatter source block with pre-bound local slot names (e.g. `props` and declared prop slots).
pub fn compile_frontmatter_with_prebound(
    source: &str,
    prebound_locals: &[String],
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new(source).tokenize()?;
    let mut compiler = Compiler::new(source, tokens, prebound_locals, *limits)?;
    compiler.compile_program()?;
    Ok(compiler.finish(compute_frontmatter_cache_key(source, prebound_locals)))
}

/// Compiles a standalone template expression against an existing local slot map.
pub fn compile_expression(
    source: &str,
    slot_map: &HashMap<String, u16>,
    base_span: SourceSpan,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new_with_base(source, base_span).tokenize()?;
    let mut compiler = Compiler::from_slot_map(source, tokens, slot_map, base_span, *limits)?;
    compiler.compile_standalone_expr()?;
    Ok(compiler.finish(blake3_hash(source.as_bytes())))
}
