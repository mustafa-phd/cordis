//! O(1) content-addressed template cache, cycle-safe HMR reverse-dependency graph,
//! `IntegrityLedger` audit logging, and FIPS 204 ML-DSA-65 signed `postcard` bundle verification.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65Signature,
};
use serde::{Deserialize, Serialize};

use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, PropSchema, TemplateCompiler, compute_template_hash};
use crate::service::ComponentRegistryLink;

/// Domain-separation context string for FIPS 204 ML-DSA-65 template bundle signatures.
pub const TEMPLATE_BUNDLE_CONTEXT: &[u8] = b"cordis-template-bundle-v1";

/// Compact O(1) template identifier assigned per registered path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TemplateId(pub u64);

/// Outcome of registering or reloading a template in [`TemplateCache`].
#[derive(Debug, Clone)]
pub enum CacheUpdateOutcome {
    /// Compiled and inserted a new artifact into the cache.
    Compiled {
        id: TemplateId,
        hash: Blake3Hash,
        template: Arc<CompiledTemplate>,
    },
    /// Content hash matched an existing artifact (deduplicated without recompilation).
    Deduplicated {
        id: TemplateId,
        hash: Blake3Hash,
        template: Arc<CompiledTemplate>,
    },
    /// Source hash matched the path's currently cached digest (no-op skip).
    Unchanged {
        id: TemplateId,
        hash: Blake3Hash,
        template: Arc<CompiledTemplate>,
    },
}

impl CacheUpdateOutcome {
    /// Returns the [`TemplateId`].
    #[inline]
    pub const fn id(&self) -> TemplateId {
        match self {
            Self::Compiled { id, .. }
            | Self::Deduplicated { id, .. }
            | Self::Unchanged { id, .. } => *id,
        }
    }

    /// Returns the content-addressed [`Blake3Hash`].
    #[inline]
    pub const fn hash(&self) -> Blake3Hash {
        match self {
            Self::Compiled { hash, .. }
            | Self::Deduplicated { hash, .. }
            | Self::Unchanged { hash, .. } => *hash,
        }
    }

    /// Returns the compiled template handle.
    #[inline]
    pub fn template(&self) -> &Arc<CompiledTemplate> {
        match self {
            Self::Compiled { template, .. }
            | Self::Deduplicated { template, .. }
            | Self::Unchanged { template, .. } => template,
        }
    }
}

/// Signed `postcard`-encoded production template bundle verified with FIPS 204 ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTemplateBundle {
    /// Logical template path (e.g. `"pages/index.cordis"`).
    pub path: String,
    /// Raw `postcard`-serialized [`CompiledTemplate`] bytes.
    pub payload: Vec<u8>,
    /// Canonical domain-separated BLAKE3 digest binding `path` and `payload`.
    pub digest: Blake3Hash,
    /// FIPS 204 ML-DSA-65 signature over `digest` with [`TEMPLATE_BUNDLE_CONTEXT`].
    pub signature: MlDsa65Signature,
}

impl SignedTemplateBundle {
    /// Computes the canonical domain-separated, length-prefixed BLAKE3 digest
    /// binding `path` and `payload` together.
    pub fn compute_digest(path: &str, payload: &[u8]) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher.update(TEMPLATE_BUNDLE_CONTEXT);
        hasher.update(&[0u8]);
        hasher.update_len_prefixed(path.as_bytes());
        hasher.update_len_prefixed(payload);
        hasher.finalize()
    }

    /// Signs a [`CompiledTemplate`] into a [`SignedTemplateBundle`] using `keypair`.
    pub fn sign(
        path: impl Into<String>,
        template: &CompiledTemplate,
        keypair: &MlDsa65Keypair,
    ) -> Result<Self, TemplateError> {
        let path = path.into();
        let payload = template.to_postcard()?;
        let digest = Self::compute_digest(&path, &payload);
        let signature = keypair
            .secret_key()
            .sign_deterministic(digest.as_bytes(), TEMPLATE_BUNDLE_CONTEXT)?;
        Ok(Self {
            path,
            payload,
            digest,
            signature,
        })
    }

    /// Verifies the BLAKE3 digest and FIPS 204 ML-DSA-65 signature via
    /// [`MlDsa65PublicKey::verify_strict`] before decoding the [`CompiledTemplate`].
    pub fn verify(&self, public_key: &MlDsa65PublicKey) -> Result<CompiledTemplate, TemplateError> {
        let actual_digest = Self::compute_digest(&self.path, &self.payload);
        if actual_digest != self.digest {
            return Err(TemplateError::Integrity(IntegrityError::DigestMismatch {
                label: self.path.clone(),
                expected: self.digest,
                actual: actual_digest,
            }));
        }
        public_key.verify_strict(
            actual_digest.as_bytes(),
            &self.signature,
            TEMPLATE_BUNDLE_CONTEXT,
        )?;
        CompiledTemplate::from_postcard(&self.payload)
    }

    /// Encodes this signed bundle to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a signed bundle from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        postcard::from_bytes(bytes).map_err(TemplateError::from)
    }
}

struct CachedArtifact {
    template: Arc<CompiledTemplate>,
    generation: u64,
}

/// O(1) content-addressed template cache with reverse-dependency HMR invalidation,
/// tamper-evident [`IntegrityLedger`], and optional ML-DSA-65 bundle verification.
pub struct TemplateCache {
    /// O(1) content-addressed artifact table (`Blake3Hash -> CachedArtifact`).
    artifacts: HashMap<Blake3Hash, CachedArtifact>,
    /// O(1) inverse reference map (`Blake3Hash -> {TemplateId}`) for immediate zero-refcount eviction.
    hash_to_ids: HashMap<Blake3Hash, HashSet<TemplateId>>,
    /// Generation-stamped FIFO insertion order of artifact hashes for O(1) amortized capacity-bound eviction.
    insertion_order: VecDeque<(Blake3Hash, u64)>,
    /// Next monotonic artifact insertion generation.
    next_artifact_gen: u64,
    /// Optional maximum number of cached compiled artifacts.
    max_artifacts: Option<usize>,
    /// O(1) path -> `TemplateId` index.
    path_to_id: HashMap<PathBuf, TemplateId>,
    /// O(1) `TemplateId` -> path index.
    id_to_path: HashMap<TemplateId, PathBuf>,
    /// O(1) `TemplateId` -> active `Blake3Hash` index (absent when invalidated).
    id_to_hash: HashMap<TemplateId, Blake3Hash>,
    /// O(1) `TemplateId` -> registered `PropSchema` persisted across hot reloads.
    id_to_props: HashMap<TemplateId, PropSchema>,
    /// Forward dependency edges (`parent -> {imported deps}`).
    forward_deps: HashMap<TemplateId, HashSet<TemplateId>>,
    /// Reverse dependency edges (`dep -> {parents that import dep}`).
    reverse_deps: HashMap<TemplateId, HashSet<TemplateId>>,
    /// Optional link to a parent [`crate::service::TemplateService`]'s component library snapshot.
    component_link: Option<Arc<ComponentRegistryLink>>,
    /// Tamper-evident BLAKE3 hash chain of compile, reload, invalidation, and verification events.
    ledger: IntegrityLedger,
    /// Optional FIPS 204 ML-DSA-65 public key for production bundle verification.
    public_key: Option<MlDsa65PublicKey>,
    /// Compiler used for source compilation.
    compiler: TemplateCompiler,
    /// Next monotonic `TemplateId`.
    next_id: u64,
    /// Count of actual template compilations performed.
    compile_count: u64,
    /// Count of skipped compilations due to unchanged `Blake3Hash`.
    skip_count: u64,
}

impl Default for TemplateCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateCache {
    /// Creates an empty [`TemplateCache`] with default [`TemplateCompiler`].
    pub fn new() -> Self {
        Self {
            artifacts: HashMap::new(),
            hash_to_ids: HashMap::new(),
            insertion_order: VecDeque::new(),
            next_artifact_gen: 1,
            max_artifacts: None,
            path_to_id: HashMap::new(),
            id_to_path: HashMap::new(),
            id_to_hash: HashMap::new(),
            id_to_props: HashMap::new(),
            forward_deps: HashMap::new(),
            reverse_deps: HashMap::new(),
            component_link: None,
            ledger: IntegrityLedger::new(),
            public_key: None,
            compiler: TemplateCompiler::new(),
            next_id: 1,
            compile_count: 0,
            skip_count: 0,
        }
    }

    /// Configures a custom [`TemplateCompiler`].
    pub fn with_compiler(mut self, compiler: TemplateCompiler) -> Self {
        self.compiler = compiler;
        self
    }

    /// Configures the FIPS 204 ML-DSA-65 public key used for signed production bundles.
    pub fn with_public_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        self.public_key = Some(public_key);
        self
    }

    /// Configures an optional upper bound on the number of cached compiled artifacts.
    ///
    /// Values less than `1` are clamped to `1` so the newly compiled artifact can be stored.
    pub fn with_max_artifacts(mut self, max_artifacts: usize) -> Self {
        self.set_max_artifacts(Some(max_artifacts));
        self
    }

    /// Sets or clears the optional artifact capacity bound.
    pub fn set_max_artifacts(&mut self, max_artifacts: Option<usize>) {
        match max_artifacts {
            Some(cap) => {
                let cap = cap.max(1);
                let was_unbounded = self.max_artifacts.is_none();
                self.max_artifacts = Some(cap);
                if was_unbounded {
                    let mut entries: Vec<(Blake3Hash, u64)> = self
                        .artifacts
                        .iter()
                        .map(|(&hash, entry)| (hash, entry.generation))
                        .collect();
                    entries.sort_unstable_by_key(|&(_, generation)| generation);
                    self.insertion_order = VecDeque::from(entries);
                }
                self.evict_to_capacity(cap);
                self.prune_insertion_order();
            }
            None => {
                self.max_artifacts = None;
                self.insertion_order.clear();
            }
        }
    }

    /// Returns the configured artifact capacity bound, if any.
    #[inline]
    pub const fn max_artifacts(&self) -> Option<usize> {
        self.max_artifacts
    }

    /// Attaches a [`ComponentRegistryLink`] so cache reloads and removals refresh component snapshots.
    pub(crate) fn with_component_link(mut self, link: Arc<ComponentRegistryLink>) -> Self {
        self.component_link = Some(link);
        self
    }

    fn notify_component_refresh(&self, id: TemplateId, template: &Arc<CompiledTemplate>) {
        if let Some(link) = &self.component_link {
            link.refresh_template(id, template);
        }
    }

    fn notify_component_remove(&self, id: TemplateId) {
        if let Some(link) = &self.component_link {
            link.remove_template(id);
        }
    }

    fn wire_import_dependencies(
        &mut self,
        id: TemplateId,
        parent_path: &Path,
        template: &CompiledTemplate,
    ) {
        let mut deps = HashSet::with_capacity(template.imports.len());
        for import in &template.imports {
            if let Some(resolved) = resolve_relative_import_path(parent_path, &import.path) {
                let dep_id = self.intern_path(resolved);
                if dep_id != id {
                    deps.insert(dep_id);
                }
            }
        }
        self.set_dependencies(id, deps);
    }

    /// Sets or replaces the ML-DSA-65 public key.
    pub fn set_public_key(&mut self, public_key: MlDsa65PublicKey) {
        self.public_key = Some(public_key);
    }

    fn is_live_queue_entry(&self, hash: &Blake3Hash, generation: u64) -> bool {
        self.artifacts
            .get(hash)
            .is_some_and(|entry| entry.generation == generation)
    }

    fn prune_insertion_order(&mut self) {
        let Some(cap) = self.max_artifacts else {
            return;
        };
        while let Some(&(hash, generation)) = self.insertion_order.front() {
            if self.is_live_queue_entry(&hash, generation) {
                break;
            }
            self.insertion_order.pop_front();
        }
        let compact_threshold = cap.saturating_mul(2).max(64);
        if self.insertion_order.len() > compact_threshold {
            self.insertion_order.retain(|&(hash, generation)| {
                self.artifacts
                    .get(&hash)
                    .is_some_and(|entry| entry.generation == generation)
            });
        }
    }

    fn evict_to_capacity(&mut self, target_len: usize) {
        while self.artifacts.len() > target_len {
            let Some((oldest, generation)) = self.insertion_order.pop_front() else {
                break;
            };
            if !self.is_live_queue_entry(&oldest, generation) {
                continue;
            }
            if self.artifacts.remove(&oldest).is_some()
                && let Some(ids) = self.hash_to_ids.remove(&oldest)
            {
                for tid in ids {
                    if self.id_to_hash.get(&tid) == Some(&oldest) {
                        self.id_to_hash.remove(&tid);
                    }
                }
            }
        }
    }

    fn insert_artifact(&mut self, hash: Blake3Hash, template: Arc<CompiledTemplate>) {
        if self.artifacts.contains_key(&hash) {
            return;
        }
        if let Some(cap) = self.max_artifacts {
            self.evict_to_capacity(cap.saturating_sub(1));
        }
        let generation = self.next_artifact_gen;
        self.next_artifact_gen += 1;
        self.artifacts.insert(
            hash,
            CachedArtifact {
                template,
                generation,
            },
        );
        if self.max_artifacts.is_some() {
            self.insertion_order.push_back((hash, generation));
            self.prune_insertion_order();
        }
    }

    fn release_artifact_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
        if let Some(ids) = self.hash_to_ids.get_mut(&hash) {
            ids.remove(&id);
            if ids.is_empty() {
                self.hash_to_ids.remove(&hash);
                self.artifacts.remove(&hash);
                self.prune_insertion_order();
            }
        }
    }

    fn set_id_hash(&mut self, id: TemplateId, new_hash: Blake3Hash) {
        if self.id_to_hash.get(&id) == Some(&new_hash) {
            return;
        }
        if let Some(old_hash) = self.id_to_hash.insert(id, new_hash) {
            self.release_artifact_ref(id, old_hash);
        }
        self.hash_to_ids.entry(new_hash).or_default().insert(id);
    }

    fn clear_id_hash(&mut self, id: TemplateId) -> Option<Blake3Hash> {
        let old_hash = self.id_to_hash.remove(&id)?;
        self.release_artifact_ref(id, old_hash);
        Some(old_hash)
    }

    /// Allocates or retrieves the [`TemplateId`] for `path` in O(1) time.
    pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(&id) = self.path_to_id.get(&path_buf) {
            return id;
        }
        let id = TemplateId(self.next_id);
        self.next_id += 1;
        self.path_to_id.insert(path_buf.clone(), id);
        self.id_to_path.insert(id, path_buf);
        id
    }

    /// Compiles (or deduplicates) a template from source under `path` and logs to [`IntegrityLedger`].
    pub fn compile_and_insert(
        &mut self,
        path: impl AsRef<Path>,
        source: &str,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        self.compile_and_insert_with_props(path, source, PropSchema::new())
    }

    /// Compiles (or deduplicates) a template with an explicit [`PropSchema`] under `path`.
    pub fn compile_and_insert_with_props(
        &mut self,
        path: impl AsRef<Path>,
        source: &str,
        prop_schema: PropSchema,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        let path_ref = path.as_ref();
        let id = self.intern_path(path_ref);
        let hash = compute_template_hash(source, &prop_schema);

        // Fast no-op skip if this path already maps to the exact same Blake3Hash.
        if self.id_to_hash.get(&id) == Some(&hash)
            && let Some(existing) = self.artifacts.get(&hash)
        {
            let template = Arc::clone(&existing.template);
            self.id_to_props.insert(id, prop_schema);
            self.skip_count += 1;
            return Ok(CacheUpdateOutcome::Unchanged { id, hash, template });
        }

        // O(1) content deduplication when another path already compiled identical (source, prop_schema).
        if let Some(existing) = self.artifacts.get(&hash) {
            let template = Arc::clone(&existing.template);
            self.id_to_props.insert(id, prop_schema);
            self.set_id_hash(id, hash);
            self.wire_import_dependencies(id, path_ref, &template);
            self.notify_component_refresh(id, &template);
            self.ledger.append("template.deduplicate", hash);
            return Ok(CacheUpdateOutcome::Deduplicated { id, hash, template });
        }

        let compiled = self
            .compiler
            .compile_with_props(source, prop_schema.clone())?;
        let template = Arc::new(compiled);
        self.insert_artifact(hash, Arc::clone(&template));
        self.id_to_props.insert(id, prop_schema);
        self.set_id_hash(id, hash);
        self.wire_import_dependencies(id, path_ref, &template);
        self.notify_component_refresh(id, &template);
        self.compile_count += 1;
        self.ledger.append("template.compile", hash);

        Ok(CacheUpdateOutcome::Compiled { id, hash, template })
    }

    /// Reloads a template at `path` with `new_source`:
    /// - Reuses the [`PropSchema`] previously registered for `path` (if any).
    /// - If `Blake3Hash` is unchanged, skips recompilation and invalidation.
    /// - Otherwise invalidates `path` and its transitive reverse dependents (evicting
    ///   unreferenced artifacts), compiles/deduplicates, wires relative import dependencies,
    ///   refreshes any linked component snapshots, and records the reload in [`IntegrityLedger`].
    pub fn reload_source(
        &mut self,
        path: impl AsRef<Path>,
        new_source: &str,
    ) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
        let path_ref = path.as_ref();
        let id = self.intern_path(path_ref);
        let prop_schema = self.id_to_props.get(&id).cloned().unwrap_or_default();
        let new_hash = compute_template_hash(new_source, &prop_schema);

        if self.id_to_hash.get(&id) == Some(&new_hash)
            && let Some(existing) = self.artifacts.get(&new_hash)
        {
            let template = Arc::clone(&existing.template);
            self.skip_count += 1;
            return Ok((
                CacheUpdateOutcome::Unchanged {
                    id,
                    hash: new_hash,
                    template,
                },
                Vec::new(),
            ));
        }

        let invalidated = self.invalidate(id);

        let outcome = if let Some(existing) = self.artifacts.get(&new_hash) {
            let template = Arc::clone(&existing.template);
            self.set_id_hash(id, new_hash);
            self.wire_import_dependencies(id, path_ref, &template);
            self.notify_component_refresh(id, &template);
            self.ledger.append("template.reload", new_hash);
            CacheUpdateOutcome::Deduplicated {
                id,
                hash: new_hash,
                template,
            }
        } else {
            let compiled = self.compiler.compile_with_props(new_source, prop_schema)?;
            let template = Arc::new(compiled);
            self.insert_artifact(new_hash, Arc::clone(&template));
            self.set_id_hash(id, new_hash);
            self.wire_import_dependencies(id, path_ref, &template);
            self.notify_component_refresh(id, &template);
            self.compile_count += 1;
            self.ledger.append("template.reload", new_hash);
            CacheUpdateOutcome::Compiled {
                id,
                hash: new_hash,
                template,
            }
        };

        Ok((outcome, invalidated))
    }

    /// Verifies and loads a signed `postcard` [`SignedTemplateBundle`] into the cache.
    ///
    /// Rejects the bundle if no [`MlDsa65PublicKey`] is configured or if the digest or
    /// FIPS 204 ML-DSA-65 signature verification fails.
    pub fn load_signed_bundle(
        &mut self,
        bundle: &SignedTemplateBundle,
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        let Some(pk) = &self.public_key else {
            return Err(TemplateError::Integrity(IntegrityError::VerificationFailed));
        };
        let compiled = bundle.verify(pk)?;
        let hash = compiled.hash;
        let prop_schema = compiled.prop_schema.clone();
        let bundle_path = Path::new(&bundle.path);
        let id = self.intern_path(bundle_path);
        let template = if let Some(existing) = self.artifacts.get(&hash) {
            Arc::clone(&existing.template)
        } else {
            let arc = Arc::new(compiled);
            self.insert_artifact(hash, Arc::clone(&arc));
            arc
        };
        self.id_to_props.insert(id, prop_schema);
        self.set_id_hash(id, hash);
        self.wire_import_dependencies(id, bundle_path, &template);
        self.notify_component_refresh(id, &template);
        self.ledger
            .append("template.bundle_verified", bundle.digest);
        Ok((id, template))
    }

    /// Registers a dependency edge `parent -> dep` (meaning `parent` imports `dep`) in O(1) time.
    pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
        self.forward_deps.entry(parent).or_default().insert(dep);
        self.reverse_deps.entry(dep).or_default().insert(parent);
    }

    /// Replaces the complete dependency set of `parent`, keeping `reverse_deps` consistent in O(deg).
    pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
        if let Some(old_deps) = self.forward_deps.remove(&parent) {
            for old_dep in old_deps {
                if let Some(rev) = self.reverse_deps.get_mut(&old_dep) {
                    rev.remove(&parent);
                    if rev.is_empty() {
                        self.reverse_deps.remove(&old_dep);
                    }
                }
            }
        }
        for &dep in &deps {
            self.reverse_deps.entry(dep).or_default().insert(parent);
        }
        if !deps.is_empty() {
            self.forward_deps.insert(parent, deps);
        }
    }

    /// Invalidates `root` and all of its transitive reverse dependents, evicting only
    /// affected entries while leaving sibling and unrelated templates cached.
    ///
    /// Tracks a `visited: HashSet<TemplateId>` so cyclic component imports terminate cleanly.
    pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
        let mut visited: HashSet<TemplateId> = HashSet::new();
        let mut queue: VecDeque<TemplateId> = VecDeque::new();
        let mut evicted = Vec::new();

        visited.insert(root);
        queue.push_back(root);

        while let Some(current) = queue.pop_front() {
            let prev_hash = self.clear_id_hash(current).unwrap_or(Blake3Hash::ZERO);
            evicted.push(current);
            self.ledger.append("template.invalidate", prev_hash);

            if let Some(dependents) = self.reverse_deps.get(&current) {
                for &dep_parent in dependents {
                    if visited.insert(dep_parent) {
                        queue.push_back(dep_parent);
                    }
                }
            }
        }

        evicted
    }

    /// Invalidates the template registered at `path` (if any) and its transitive dependents.
    pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
        let Some(&id) = self.path_to_id.get(path.as_ref()) else {
            return Vec::new();
        };
        self.invalidate(id)
    }

    /// Removes a template path (e.g. on file deletion) and invalidates its transitive dependents.
    pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
        let Some(id) = self.path_to_id.remove(path.as_ref()) else {
            return Vec::new();
        };
        let evicted = self.invalidate(id);
        self.id_to_path.remove(&id);
        self.id_to_props.remove(&id);
        self.set_dependencies(id, HashSet::new());
        self.notify_component_remove(id);
        evicted
    }

    /// O(1) lookup of a compiled template by its content-addressed [`Blake3Hash`].
    #[inline]
    pub fn get_by_hash(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
        self.artifacts
            .get(hash)
            .map(|entry| Arc::clone(&entry.template))
    }

    /// O(1) lookup of a compiled template by [`TemplateId`].
    #[inline]
    pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
        let hash = self.id_to_hash.get(&id)?;
        self.artifacts
            .get(hash)
            .map(|entry| Arc::clone(&entry.template))
    }

    /// O(1) lookup of a compiled template by filesystem path.
    #[inline]
    pub fn get_by_path(&self, path: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
        let id = *self.path_to_id.get(path.as_ref())?;
        self.get_by_id(id)
    }

    /// O(1) lookup of [`TemplateId`] by path.
    #[inline]
    pub fn id_for_path(&self, path: impl AsRef<Path>) -> Option<TemplateId> {
        self.path_to_id.get(path.as_ref()).copied()
    }

    /// O(1) lookup of the active [`Blake3Hash`] for `id`.
    #[inline]
    pub fn hash_for_id(&self, id: TemplateId) -> Option<Blake3Hash> {
        self.id_to_hash.get(&id).copied()
    }

    /// Number of unique content-addressed compiled artifacts stored in the cache.
    #[inline]
    pub fn artifact_count(&self) -> usize {
        self.artifacts.len()
    }

    /// Number of active [`TemplateId`]s currently referencing `hash` in O(1) time.
    #[inline]
    pub fn artifact_ref_count(&self, hash: &Blake3Hash) -> usize {
        self.hash_to_ids.get(hash).map_or(0, HashSet::len)
    }

    /// Number of currently warm (non-invalidated) template IDs.
    #[inline]
    pub fn warm_count(&self) -> usize {
        self.id_to_hash.len()
    }

    /// Total number of compilations performed (excludes deduplications and unchanged skips).
    #[inline]
    pub const fn compile_count(&self) -> u64 {
        self.compile_count
    }

    /// Total number of unchanged-hash skips.
    #[inline]
    pub const fn skip_count(&self) -> u64 {
        self.skip_count
    }

    /// Borrows the tamper-evident [`IntegrityLedger`].
    #[inline]
    pub const fn ledger(&self) -> &IntegrityLedger {
        &self.ledger
    }

    /// Verifies the entire [`IntegrityLedger`] BLAKE3 hash chain from genesis to head.
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.ledger.verify()
    }
}

/// Resolves a relative frontmatter import specifier (`./...` or `../...`) lexically
/// against `parent_path` with zero filesystem I/O so native and `wasm32` targets
/// behave identically. Returns `None` for non-relative/bare module specifiers.
fn resolve_relative_import_path(parent_path: &Path, specifier: &str) -> Option<PathBuf> {
    if !(specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier.starts_with(".\\")
        || specifier.starts_with("..\\"))
    {
        return None;
    }

    let base_dir = parent_path.parent().unwrap_or_else(|| Path::new(""));
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut is_abs = false;
    let mut stack: Vec<std::ffi::OsString> = Vec::new();

    for comp in base_dir.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = stack.last()
                    && last != ".."
                {
                    stack.pop();
                } else if !is_abs {
                    stack.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }

    for seg in specifier.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last()
                    && last != ".."
                {
                    stack.pop();
                } else if !is_abs {
                    stack.push(std::ffi::OsString::from(".."));
                }
            }
            normal => stack.push(std::ffi::OsString::from(normal)),
        }
    }

    if stack.is_empty() {
        return None;
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if is_abs {
        out.push(Component::RootDir.as_os_str());
    }
    for seg in stack {
        out.push(seg);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insertion_order_stays_empty_when_unbounded_and_compacts_when_bounded() {
        let mut cache = TemplateCache::new();
        for i in 0..200 {
            cache
                .reload_source("pages/unbounded.cordis", &format!("<p>{i}</p>"))
                .expect("reload unbounded");
        }
        assert_eq!(cache.artifact_count(), 1);
        assert!(
            cache.insertion_order.is_empty(),
            "insertion_order must not accumulate entries when max_artifacts is None"
        );

        // Switching to Some(cap) seeds insertion_order; repeated stale releases compact it.
        cache.set_max_artifacts(Some(4));
        assert_eq!(cache.insertion_order.len(), 1);
        // Pin an oldest entry at the front so stale entries accumulate behind it until compaction.
        cache
            .compile_and_insert("pages/anchor.cordis", "<p>anchor</p>")
            .expect("insert anchor");
        for i in 0..150 {
            cache
                .reload_source("pages/churn.cordis", &format!("<p>churn-{i}</p>"))
                .expect("reload churn");
            assert!(
                cache.insertion_order.len() <= 64,
                "insertion_order must be compacted at cap.saturating_mul(2).max(64)"
            );
        }

        // Clearing max_artifacts clears insertion_order immediately.
        cache.set_max_artifacts(None);
        assert!(cache.insertion_order.is_empty());
    }
}
