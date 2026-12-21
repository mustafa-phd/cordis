//! O(1) content-addressed template cache, cycle-safe HMR reverse-dependency graph,
//! `IntegrityLedger` audit logging, and FIPS 204 ML-DSA-65 signed `postcard` bundle verification.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65Signature, blake3_hash,
};
use serde::{Deserialize, Serialize};

use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, PropSchema, TemplateCompiler};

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

/// O(1) content-addressed template cache with reverse-dependency HMR invalidation,
/// tamper-evident [`IntegrityLedger`], and optional ML-DSA-65 bundle verification.
pub struct TemplateCache {
    /// O(1) content-addressed artifact table (`Blake3Hash -> Arc<CompiledTemplate>`).
    artifacts: HashMap<Blake3Hash, Arc<CompiledTemplate>>,
    /// O(1) path -> `TemplateId` index.
    path_to_id: HashMap<PathBuf, TemplateId>,
    /// O(1) `TemplateId` -> path index.
    id_to_path: HashMap<TemplateId, PathBuf>,
    /// O(1) `TemplateId` -> active `Blake3Hash` index (absent when invalidated).
    id_to_hash: HashMap<TemplateId, Blake3Hash>,
    /// Forward dependency edges (`parent -> {imported deps}`).
    forward_deps: HashMap<TemplateId, HashSet<TemplateId>>,
    /// Reverse dependency edges (`dep -> {parents that import dep}`).
    reverse_deps: HashMap<TemplateId, HashSet<TemplateId>>,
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
            path_to_id: HashMap::new(),
            id_to_path: HashMap::new(),
            id_to_hash: HashMap::new(),
            forward_deps: HashMap::new(),
            reverse_deps: HashMap::new(),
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

    /// Sets or replaces the ML-DSA-65 public key.
    pub fn set_public_key(&mut self, public_key: MlDsa65PublicKey) {
        self.public_key = Some(public_key);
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
        let id = self.intern_path(path);
        let hash = blake3_hash(source.as_bytes());

        // Fast no-op skip if this path already maps to the exact same Blake3Hash.
        if self.id_to_hash.get(&id) == Some(&hash)
            && let Some(existing) = self.artifacts.get(&hash)
        {
            self.skip_count += 1;
            return Ok(CacheUpdateOutcome::Unchanged {
                id,
                hash,
                template: Arc::clone(existing),
            });
        }

        // O(1) content deduplication when another path already compiled identical source.
        if let Some(existing) = self.artifacts.get(&hash) {
            let template = Arc::clone(existing);
            self.id_to_hash.insert(id, hash);
            self.ledger.append("template.deduplicate", hash);
            return Ok(CacheUpdateOutcome::Deduplicated { id, hash, template });
        }

        let compiled = self.compiler.compile_with_props(source, prop_schema)?;
        let template = Arc::new(compiled);
        self.artifacts.insert(hash, Arc::clone(&template));
        self.id_to_hash.insert(id, hash);
        self.compile_count += 1;
        self.ledger.append("template.compile", hash);

        Ok(CacheUpdateOutcome::Compiled { id, hash, template })
    }

    /// Reloads a template at `path` with `new_source`:
    /// - If `Blake3Hash` is unchanged, skips recompilation and invalidation.
    /// - Otherwise invalidates `path` and its transitive reverse dependents, compiles/deduplicates,
    ///   and records the reload in [`IntegrityLedger`].
    pub fn reload_source(
        &mut self,
        path: impl AsRef<Path>,
        new_source: &str,
    ) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
        let id = self.intern_path(path.as_ref());
        let new_hash = blake3_hash(new_source.as_bytes());

        if self.id_to_hash.get(&id) == Some(&new_hash)
            && let Some(existing) = self.artifacts.get(&new_hash)
        {
            self.skip_count += 1;
            return Ok((
                CacheUpdateOutcome::Unchanged {
                    id,
                    hash: new_hash,
                    template: Arc::clone(existing),
                },
                Vec::new(),
            ));
        }

        let invalidated = self.invalidate(id);

        let outcome = if let Some(existing) = self.artifacts.get(&new_hash) {
            let template = Arc::clone(existing);
            self.id_to_hash.insert(id, new_hash);
            self.ledger.append("template.reload", new_hash);
            CacheUpdateOutcome::Deduplicated {
                id,
                hash: new_hash,
                template,
            }
        } else {
            let compiled = self.compiler.compile(new_source)?;
            let template = Arc::new(compiled);
            self.artifacts.insert(new_hash, Arc::clone(&template));
            self.id_to_hash.insert(id, new_hash);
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
        let id = self.intern_path(&bundle.path);
        let template = if let Some(existing) = self.artifacts.get(&hash) {
            Arc::clone(existing)
        } else {
            let arc = Arc::new(compiled);
            self.artifacts.insert(hash, Arc::clone(&arc));
            arc
        };
        self.id_to_hash.insert(id, hash);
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
            let prev_hash = self.id_to_hash.remove(&current).unwrap_or(Blake3Hash::ZERO);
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
        self.set_dependencies(id, HashSet::new());
        evicted
    }

    /// O(1) lookup of a compiled template by its content-addressed [`Blake3Hash`].
    #[inline]
    pub fn get_by_hash(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
        self.artifacts.get(hash).cloned()
    }

    /// O(1) lookup of a compiled template by [`TemplateId`].
    #[inline]
    pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
        let hash = self.id_to_hash.get(&id)?;
        self.artifacts.get(hash).cloned()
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
