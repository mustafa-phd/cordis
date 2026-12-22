//! O(1) content-addressed template cache, cycle-safe HMR reverse-dependency graph,
//! `IntegrityLedger` audit logging, and FIPS 204 ML-DSA-65 signed `postcard` bundle verification.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65Signature,
};
use serde::{Deserialize, Serialize};

use crate::codec::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_with_limits,
};
use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, PropSchema, TemplateCompiler, compute_template_hash};
use crate::service::ComponentRegistryLink;

/// Current binary format version of [`SignedTemplateBundle`].
pub const TEMPLATE_BUNDLE_VERSION: u16 = 1;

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
    #[inline]
    pub const fn id(&self) -> TemplateId {
        match self {
            Self::Compiled { id, .. }
            | Self::Deduplicated { id, .. }
            | Self::Unchanged { id, .. } => *id,
        }
    }

    #[inline]
    pub const fn hash(&self) -> Blake3Hash {
        match self {
            Self::Compiled { hash, .. }
            | Self::Deduplicated { hash, .. }
            | Self::Unchanged { hash, .. } => *hash,
        }
    }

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
    pub version: u16,
    pub key_id: Blake3Hash,
    pub path: String,
    pub payload: Vec<u8>,
    pub digest: Blake3Hash,
    pub signature: MlDsa65Signature,
}

impl SignedTemplateBundle {
    /// Computes the canonical domain-separated, length-prefixed BLAKE3 digest binding
    /// `version`, `key_id`, `path`, and `payload`.
    pub fn compute_digest(
        version: u16,
        key_id: &Blake3Hash,
        path: &str,
        payload: &[u8],
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(TEMPLATE_BUNDLE_CONTEXT)
            .update(&[0u8])
            .update(&version.to_le_bytes())
            .update(key_id.as_bytes())
            .update_len_prefixed(path.as_bytes())
            .update_len_prefixed(payload);
        hasher.finalize()
    }

    /// Signs a [`CompiledTemplate`] into a [`SignedTemplateBundle`] using hedged FIPS 204
    /// ML-DSA-65 signing with the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(
        path: impl Into<String>,
        template: &CompiledTemplate,
        keypair: &MlDsa65Keypair,
    ) -> Result<Self, TemplateError> {
        let path = path.into();
        let key_id = keypair.public_key().key_id();
        let payload = template.to_postcard()?;
        let digest = Self::compute_digest(TEMPLATE_BUNDLE_VERSION, &key_id, &path, &payload);
        let signature = keypair
            .secret_key()
            .sign(digest.as_bytes(), TEMPLATE_BUNDLE_CONTEXT)?;
        Ok(Self {
            version: TEMPLATE_BUNDLE_VERSION,
            key_id,
            path,
            payload,
            digest,
            signature,
        })
    }

    /// Signs a [`CompiledTemplate`] into a [`SignedTemplateBundle`] using deterministic FIPS 204
    /// ML-DSA-65 signing for reproducible builds and `wasm32-unknown-unknown` targets.
    pub fn sign_deterministic(
        path: impl Into<String>,
        template: &CompiledTemplate,
        keypair: &MlDsa65Keypair,
    ) -> Result<Self, TemplateError> {
        let path = path.into();
        let key_id = keypair.public_key().key_id();
        let payload = template.to_postcard()?;
        let digest = Self::compute_digest(TEMPLATE_BUNDLE_VERSION, &key_id, &path, &payload);
        let signature = keypair
            .secret_key()
            .sign_deterministic(digest.as_bytes(), TEMPLATE_BUNDLE_CONTEXT)?;
        Ok(Self {
            version: TEMPLATE_BUNDLE_VERSION,
            key_id,
            path,
            payload,
            digest,
            signature,
        })
    }

    /// Verifies the payload byte cap, bundle version, `key_id`, BLAKE3 digest, and FIPS 204
    /// ML-DSA-65 signature against `public_key` before decoding the [`CompiledTemplate`].
    pub fn verify(&self, public_key: &MlDsa65PublicKey) -> Result<CompiledTemplate, TemplateError> {
        self.verify_with_max_bytes(public_key, DEFAULT_MAX_POSTCARD_BYTES)
    }

    /// Verifies this bundle against `public_key` while enforcing `max_bytes` on `self.payload`
    /// before hashing, signature verification, or deserialization.
    pub fn verify_with_max_bytes(
        &self,
        public_key: &MlDsa65PublicKey,
        max_bytes: usize,
    ) -> Result<CompiledTemplate, TemplateError> {
        if self.payload.len() > max_bytes {
            return Err(TemplateError::Codec(format!(
                "signed template bundle payload length {} exceeds maximum {} bytes",
                self.payload.len(),
                max_bytes
            )));
        }
        if self.version != TEMPLATE_BUNDLE_VERSION {
            return Err(TemplateError::Codec(format!(
                "unsupported signed template bundle version {} (expected {})",
                self.version, TEMPLATE_BUNDLE_VERSION
            )));
        }
        let actual_digest =
            Self::compute_digest(self.version, &self.key_id, &self.path, &self.payload);
        if actual_digest != self.digest {
            return Err(TemplateError::Integrity(IntegrityError::DigestMismatch {
                label: self.path.clone(),
                expected: self.digest,
                actual: actual_digest,
            }));
        }
        if self.key_id != public_key.key_id() {
            return Err(TemplateError::Integrity(IntegrityError::VerificationFailed));
        }
        public_key.verify_strict(
            actual_digest.as_bytes(),
            &self.signature,
            TEMPLATE_BUNDLE_CONTEXT,
        )?;
        CompiledTemplate::from_postcard_with_limits(
            &self.payload,
            max_bytes,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )
    }

    /// Verifies this bundle against a [`TemplateTrustStore`] in O(1) time using
    /// [`DEFAULT_MAX_POSTCARD_BYTES`].
    pub fn verify_with_trust_store(
        &self,
        trust_store: &TemplateTrustStore,
    ) -> Result<CompiledTemplate, TemplateError> {
        self.verify_with_trust_store_and_max_bytes(trust_store, DEFAULT_MAX_POSTCARD_BYTES)
    }

    /// Verifies this bundle against a [`TemplateTrustStore`] in O(1) time while enforcing
    /// `max_bytes` before key lookup, hashing, signature verification, or decoding.
    pub fn verify_with_trust_store_and_max_bytes(
        &self,
        trust_store: &TemplateTrustStore,
        max_bytes: usize,
    ) -> Result<CompiledTemplate, TemplateError> {
        if self.payload.len() > max_bytes {
            return Err(TemplateError::Codec(format!(
                "signed template bundle payload length {} exceeds maximum {} bytes",
                self.payload.len(),
                max_bytes
            )));
        }
        if self.version != TEMPLATE_BUNDLE_VERSION {
            return Err(TemplateError::Codec(format!(
                "unsupported signed template bundle version {} (expected {})",
                self.version, TEMPLATE_BUNDLE_VERSION
            )));
        }
        let Some(public_key) = trust_store.get(&self.key_id) else {
            return Err(TemplateError::Integrity(IntegrityError::VerificationFailed));
        };
        self.verify_with_max_bytes(public_key, max_bytes)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        Self::from_postcard_with_limits(
            bytes,
            DEFAULT_MAX_POSTCARD_BYTES,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )
    }

    /// Decodes a [`SignedTemplateBundle`] from `postcard` bytes with explicit byte-length
    /// and nesting-depth caps enforced before deserialization.
    pub fn from_postcard_with_limits(
        bytes: &[u8],
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<Self, TemplateError> {
        from_postcard_with_limits(bytes, max_bytes, max_depth)
    }
}

#[derive(Serialize, Deserialize)]
struct TemplateTrustStoreWire {
    keys: Vec<MlDsa65PublicKey>,
    revoked: Vec<Blake3Hash>,
}

/// O(1) trust store managing active and permanently revoked FIPS 204 ML-DSA-65 public keys
/// for [`SignedTemplateBundle`] verification, rotation, and revocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateTrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    revoked: HashSet<Blake3Hash>,
}

impl TemplateTrustStore {
    /// Creates an empty [`TemplateTrustStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a trusted [`MlDsa65PublicKey`] and returns its BLAKE3 key ID.
    ///
    /// Rejects re-inserting a permanently revoked key unless its revocation was explicitly cleared.
    pub fn insert(&mut self, public_key: MlDsa65PublicKey) -> Result<Blake3Hash, TemplateError> {
        let key_id = public_key.key_id();
        if self.revoked.contains(&key_id) {
            return Err(TemplateError::Integrity(IntegrityError::InvalidKey(
                format!("cannot insert revoked ML-DSA-65 key {key_id}"),
            )));
        }
        self.keys.insert(key_id, public_key);
        Ok(key_id)
    }

    /// Builder helper inserting a trusted [`MlDsa65PublicKey`].
    pub fn with_key(mut self, public_key: MlDsa65PublicKey) -> Result<Self, TemplateError> {
        self.insert(public_key)?;
        Ok(self)
    }

    /// Looks up an active, non-revoked [`MlDsa65PublicKey`] by `key_id` in O(1) time.
    #[inline]
    pub fn get(&self, key_id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
        if self.revoked.contains(key_id) {
            return None;
        }
        self.keys.get(key_id)
    }

    /// Returns `true` if `key_id` is currently active and not revoked.
    #[inline]
    pub fn contains(&self, key_id: &Blake3Hash) -> bool {
        !self.revoked.contains(key_id) && self.keys.contains_key(key_id)
    }

    /// Returns `true` if `key_id` has been permanently revoked.
    #[inline]
    pub fn is_revoked(&self, key_id: &Blake3Hash) -> bool {
        self.revoked.contains(key_id)
    }

    /// Removes a key from the active set without permanently revoking it.
    pub fn remove(&mut self, key_id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
        self.keys.remove(key_id)
    }

    /// Permanently revokes `key_id`, removing it from active keys and blocking future re-insertion
    /// unless explicitly cleared via [`Self::clear_revocation`].
    ///
    /// Returns `true` if `key_id` was not already revoked.
    pub fn revoke(&mut self, key_id: Blake3Hash) -> bool {
        self.keys.remove(&key_id);
        self.revoked.insert(key_id)
    }

    /// Explicitly clears the revocation mark for `key_id`, allowing future re-insertion.
    pub fn clear_revocation(&mut self, key_id: &Blake3Hash) -> bool {
        self.revoked.remove(key_id)
    }

    /// Explicitly clears all revocation marks.
    pub fn clear_revocations(&mut self) {
        self.revoked.clear();
    }

    /// Merges `other`'s revocations and non-revoked keys into `self`.
    pub fn extend_from(&mut self, other: Self) {
        for revoked_id in other.revoked {
            self.keys.remove(&revoked_id);
            self.revoked.insert(revoked_id);
        }
        for (key_id, pk) in other.keys {
            if !self.revoked.contains(&key_id) {
                self.keys.insert(key_id, pk);
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[inline]
    pub fn revoked_len(&self) -> usize {
        self.revoked.len()
    }

    pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.keys.keys()
    }

    pub fn revoked_key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.revoked.iter()
    }

    /// Computes a canonical BLAKE3 digest of the active key IDs and revoked key IDs.
    pub fn digest(&self) -> Blake3Hash {
        let mut active: Vec<Blake3Hash> = self.keys.keys().copied().collect();
        active.sort_unstable();
        let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
        revoked.sort_unstable();
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(b"cordis-template-trust-store-v1\0")
            .update(&(active.len() as u64).to_le_bytes());
        for id in active {
            hasher.update(id.as_bytes());
        }
        hasher.update(&(revoked.len() as u64).to_le_bytes());
        for id in revoked {
            hasher.update(id.as_bytes());
        }
        hasher.finalize()
    }

    /// Serializes this trust store canonically to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Deserializes a [`TemplateTrustStore`] from `postcard` bytes using default limits.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        Self::from_postcard_with_limits(
            bytes,
            DEFAULT_MAX_POSTCARD_BYTES,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )
    }

    /// Deserializes a [`TemplateTrustStore`] from `postcard` bytes with explicit limits.
    pub fn from_postcard_with_limits(
        bytes: &[u8],
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<Self, TemplateError> {
        from_postcard_with_limits(bytes, max_bytes, max_depth)
    }
}

impl Serialize for TemplateTrustStore {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut pairs: Vec<(Blake3Hash, &MlDsa65PublicKey)> =
            self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
        pairs.sort_unstable_by_key(|(id, _)| *id);
        let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
        revoked.sort_unstable();
        let wire = TemplateTrustStoreWire {
            keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
            revoked,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TemplateTrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = TemplateTrustStoreWire::deserialize(deserializer)?;
        let revoked: HashSet<Blake3Hash> = wire.revoked.into_iter().collect();
        let mut keys = HashMap::with_capacity(wire.keys.len());
        for pk in wire.keys {
            let key_id = pk.key_id();
            if !revoked.contains(&key_id) {
                keys.insert(key_id, pk);
            }
        }
        Ok(Self { keys, revoked })
    }
}

struct CachedArtifact {
    template: Arc<CompiledTemplate>,
    generation: u64,
}

/// O(1) content-addressed template cache with reverse-dependency HMR invalidation,
/// tamper-evident [`IntegrityLedger`], and optional ML-DSA-65 bundle verification.
pub struct TemplateCache {
    artifacts: HashMap<Blake3Hash, CachedArtifact>,
    hash_to_ids: HashMap<Blake3Hash, HashSet<TemplateId>>,
    insertion_order: VecDeque<(Blake3Hash, u64)>,
    next_artifact_gen: u64,
    max_artifacts: Option<usize>,
    path_to_id: HashMap<PathBuf, TemplateId>,
    id_to_path: HashMap<TemplateId, PathBuf>,
    id_to_hash: HashMap<TemplateId, Blake3Hash>,
    id_to_props: HashMap<TemplateId, PropSchema>,
    forward_deps: HashMap<TemplateId, HashSet<TemplateId>>,
    reverse_deps: HashMap<TemplateId, HashSet<TemplateId>>,
    component_link: Option<Arc<ComponentRegistryLink>>,
    ledger: IntegrityLedger,
    trust_store: TemplateTrustStore,
    max_bundle_bytes: usize,
    compiler: TemplateCompiler,
    next_id: u64,
    compile_count: u64,
    skip_count: u64,
}

impl Default for TemplateCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateCache {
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
            trust_store: TemplateTrustStore::new(),
            max_bundle_bytes: DEFAULT_MAX_POSTCARD_BYTES,
            compiler: TemplateCompiler::new(),
            next_id: 1,
            compile_count: 0,
            skip_count: 0,
        }
    }

    pub fn with_compiler(mut self, compiler: TemplateCompiler) -> Self {
        self.compiler = compiler;
        self
    }

    /// Compatibility wrapper inserting `public_key` into the cache's [`TemplateTrustStore`].
    pub fn with_public_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        let _ = self.add_trusted_key(public_key);
        self
    }

    /// Replaces the cache's [`TemplateTrustStore`] and records the update in [`IntegrityLedger`].
    pub fn with_trust_store(mut self, trust_store: TemplateTrustStore) -> Self {
        self.set_trust_store(trust_store);
        self
    }

    /// Sets the maximum accepted byte length for signed bundles and payloads.
    pub fn with_max_bundle_bytes(mut self, max_bundle_bytes: usize) -> Self {
        self.max_bundle_bytes = max_bundle_bytes;
        self
    }

    pub fn with_max_artifacts(mut self, max_artifacts: usize) -> Self {
        self.set_max_artifacts(Some(max_artifacts));
        self
    }

    pub fn set_max_artifacts(&mut self, max_artifacts: Option<usize>) {
        match max_artifacts {
            Some(cap) => {
                let cap = cap.max(1);
                if self.max_artifacts.replace(cap).is_none() {
                    let mut entries: Vec<_> = self
                        .artifacts
                        .iter()
                        .map(|(&h, e)| (h, e.generation))
                        .collect();
                    entries.sort_unstable_by_key(|&(_, g)| g);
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

    #[inline]
    pub const fn max_artifacts(&self) -> Option<usize> {
        self.max_artifacts
    }

    #[doc(hidden)]
    #[inline]
    pub fn insertion_order_len(&self) -> usize {
        self.insertion_order.len()
    }

    pub(crate) fn with_component_link(mut self, link: Arc<ComponentRegistryLink>) -> Self {
        self.component_link = Some(link);
        self
    }

    /// Compatibility wrapper inserting `public_key` into the cache's [`TemplateTrustStore`].
    pub fn set_public_key(&mut self, public_key: MlDsa65PublicKey) {
        let _ = self.add_trusted_key(public_key);
    }

    /// Replaces the cache's [`TemplateTrustStore`] and records the update in [`IntegrityLedger`].
    pub fn set_trust_store(&mut self, trust_store: TemplateTrustStore) {
        let digest = trust_store.digest();
        self.trust_store = trust_store;
        self.ledger.append("template.trust_store_updated", digest);
    }

    #[inline]
    pub const fn trust_store(&self) -> &TemplateTrustStore {
        &self.trust_store
    }

    /// Adds a trusted ML-DSA-65 public key to the [`TemplateTrustStore`] and records it in
    /// [`IntegrityLedger`]. Rejects re-inserting a revoked key.
    pub fn add_trusted_key(
        &mut self,
        public_key: MlDsa65PublicKey,
    ) -> Result<Blake3Hash, TemplateError> {
        let key_id = self.trust_store.insert(public_key)?;
        self.ledger.append("template.key_trusted", key_id);
        Ok(key_id)
    }

    /// Permanently revokes `key_id` in the [`TemplateTrustStore`] and records the revocation
    /// in [`IntegrityLedger`].
    pub fn revoke_key(&mut self, key_id: Blake3Hash) -> bool {
        let newly_revoked = self.trust_store.revoke(key_id);
        if newly_revoked {
            self.ledger.append("template.key_revoked", key_id);
        }
        newly_revoked
    }

    #[inline]
    pub fn set_max_bundle_bytes(&mut self, max_bundle_bytes: usize) {
        self.max_bundle_bytes = max_bundle_bytes;
    }

    #[inline]
    pub const fn max_bundle_bytes(&self) -> usize {
        self.max_bundle_bytes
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

    fn bind_template(
        &mut self,
        id: TemplateId,
        path: &Path,
        hash: Blake3Hash,
        prop_schema: PropSchema,
        template: &Arc<CompiledTemplate>,
    ) {
        self.id_to_props.insert(id, prop_schema);
        self.set_id_hash(id, hash);
        self.wire_import_dependencies(id, path, template);
        if let Some(link) = &self.component_link {
            link.refresh_template(id, template);
        }
    }

    fn is_live_queue_entry(&self, hash: &Blake3Hash, generation: u64) -> bool {
        self.artifacts
            .get(hash)
            .is_some_and(|e| e.generation == generation)
    }

    fn prune_insertion_order(&mut self) {
        let Some(cap) = self.max_artifacts else {
            return;
        };
        while let Some(&(h, g)) = self.insertion_order.front() {
            if self.is_live_queue_entry(&h, g) {
                break;
            }
            self.insertion_order.pop_front();
        }
        if self.insertion_order.len() > cap.saturating_mul(2).max(64) {
            self.insertion_order
                .retain(|&(h, g)| self.artifacts.get(&h).is_some_and(|e| e.generation == g));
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

    pub fn compile_and_insert(
        &mut self,
        path: impl AsRef<Path>,
        source: &str,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        self.compile_and_insert_with_props(path, source, PropSchema::new())
    }

    pub fn compile_and_insert_with_props(
        &mut self,
        path: impl AsRef<Path>,
        source: &str,
        prop_schema: PropSchema,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        let path_ref = path.as_ref();
        let id = self.intern_path(path_ref);
        let hash = compute_template_hash(source, &prop_schema);

        if self.id_to_hash.get(&id) == Some(&hash)
            && let Some(existing) = self.artifacts.get(&hash)
        {
            let template = Arc::clone(&existing.template);
            self.id_to_props.insert(id, prop_schema);
            self.skip_count += 1;
            return Ok(CacheUpdateOutcome::Unchanged { id, hash, template });
        }

        if let Some(existing) = self.artifacts.get(&hash) {
            let template = Arc::clone(&existing.template);
            self.bind_template(id, path_ref, hash, prop_schema, &template);
            self.ledger.append("template.deduplicate", hash);
            return Ok(CacheUpdateOutcome::Deduplicated { id, hash, template });
        }

        let template = Arc::new(
            self.compiler
                .compile_with_props(source, prop_schema.clone())?,
        );
        self.insert_artifact(hash, Arc::clone(&template));
        self.bind_template(id, path_ref, hash, prop_schema, &template);
        self.compile_count += 1;
        self.ledger.append("template.compile", hash);
        Ok(CacheUpdateOutcome::Compiled { id, hash, template })
    }

    /// Reloads a template at `path` with `new_source`, compiling before invalidating so errors
    /// leave the cache and linked component snapshots intact.
    pub fn reload_source(
        &mut self,
        path: impl AsRef<Path>,
        new_source: &str,
    ) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
        let path_ref = path.as_ref();
        let existing_id = self.path_to_id.get(path_ref).copied();
        let prop_schema = existing_id
            .and_then(|id| self.id_to_props.get(&id))
            .cloned()
            .unwrap_or_default();
        let new_hash = compute_template_hash(new_source, &prop_schema);

        if let Some(id) = existing_id
            && self.id_to_hash.get(&id) == Some(&new_hash)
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

        let (template, deduplicated) = if let Some(existing) = self.artifacts.get(&new_hash) {
            (Arc::clone(&existing.template), true)
        } else {
            (
                Arc::new(self.compiler.compile_with_props(new_source, prop_schema)?),
                false,
            )
        };

        let id = existing_id.unwrap_or_else(|| self.intern_path(path_ref));
        let invalidated = self.invalidate_without_notify(id);

        self.insert_artifact(new_hash, Arc::clone(&template));
        self.set_id_hash(id, new_hash);
        self.wire_import_dependencies(id, path_ref, &template);
        if let Some(link) = &self.component_link {
            link.replace_and_evict(id, &template, &invalidated[1..]);
        }
        if !deduplicated {
            self.compile_count += 1;
        }
        self.ledger.append("template.reload", new_hash);

        let outcome = if deduplicated {
            CacheUpdateOutcome::Deduplicated {
                id,
                hash: new_hash,
                template,
            }
        } else {
            CacheUpdateOutcome::Compiled {
                id,
                hash: new_hash,
                template,
            }
        };
        Ok((outcome, invalidated))
    }

    /// Verifies and loads a signed `postcard` [`SignedTemplateBundle`] into the cache.
    pub fn load_signed_bundle(
        &mut self,
        bundle: &SignedTemplateBundle,
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        let compiled = bundle
            .verify_with_trust_store_and_max_bytes(&self.trust_store, self.max_bundle_bytes)?;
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
        self.bind_template(id, bundle_path, hash, prop_schema, &template);
        self.ledger.append(
            format!("template.bundle_verified:{}", bundle.key_id),
            bundle.digest,
        );
        Ok((id, template))
    }

    /// Decodes a raw `postcard`-encoded [`SignedTemplateBundle`] under [`Self::max_bundle_bytes`]
    /// and verifies/loads it into the cache.
    pub fn load_signed_bundle_postcard(
        &mut self,
        bytes: &[u8],
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        let bundle = SignedTemplateBundle::from_postcard_with_limits(
            bytes,
            self.max_bundle_bytes,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )?;
        self.load_signed_bundle(&bundle)
    }

    pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
        self.forward_deps.entry(parent).or_default().insert(dep);
        self.reverse_deps.entry(dep).or_default().insert(parent);
    }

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

    fn invalidate_without_notify(&mut self, root: TemplateId) -> Vec<TemplateId> {
        let mut visited = HashSet::from([root]);
        let mut queue = VecDeque::from([root]);
        let mut evicted = Vec::new();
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

    pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
        let evicted = self.invalidate_without_notify(root);
        if let Some(link) = &self.component_link {
            link.evict_templates(&evicted);
        }
        evicted
    }

    pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
        self.path_to_id
            .get(path.as_ref())
            .copied()
            .map_or_else(Vec::new, |id| self.invalidate(id))
    }

    pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
        let Some(id) = self.path_to_id.remove(path.as_ref()) else {
            return Vec::new();
        };
        let evicted = self.invalidate(id);
        self.id_to_path.remove(&id);
        self.id_to_props.remove(&id);
        self.set_dependencies(id, HashSet::new());
        if let Some(link) = &self.component_link {
            link.remove_template(id);
        }
        evicted
    }

    #[inline]
    pub fn get_by_hash(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
        self.artifacts.get(hash).map(|e| Arc::clone(&e.template))
    }

    #[inline]
    pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
        self.get_by_hash(self.id_to_hash.get(&id)?)
    }

    #[inline]
    pub fn get_by_path(&self, path: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
        self.get_by_id(*self.path_to_id.get(path.as_ref())?)
    }

    #[inline]
    pub fn id_for_path(&self, path: impl AsRef<Path>) -> Option<TemplateId> {
        self.path_to_id.get(path.as_ref()).copied()
    }

    #[inline]
    pub fn hash_for_id(&self, id: TemplateId) -> Option<Blake3Hash> {
        self.id_to_hash.get(&id).copied()
    }

    #[inline]
    pub fn artifact_count(&self) -> usize {
        self.artifacts.len()
    }

    #[inline]
    pub fn artifact_ref_count(&self, hash: &Blake3Hash) -> usize {
        self.hash_to_ids.get(hash).map_or(0, HashSet::len)
    }

    #[inline]
    pub fn warm_count(&self) -> usize {
        self.id_to_hash.len()
    }

    #[inline]
    pub const fn compile_count(&self) -> u64 {
        self.compile_count
    }

    #[inline]
    pub const fn skip_count(&self) -> u64 {
        self.skip_count
    }

    #[inline]
    pub const fn ledger(&self) -> &IntegrityLedger {
        &self.ledger
    }

    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.ledger.verify()
    }
}

/// Resolves a relative frontmatter import specifier (`./...` or `../...`) lexically
/// against `parent_path` with zero filesystem I/O.
fn resolve_relative_import_path(parent_path: &Path, specifier: &str) -> Option<PathBuf> {
    if !(specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier.starts_with(".\\")
        || specifier.starts_with("..\\"))
    {
        return None;
    }
    let mut prefix: Option<OsString> = None;
    let mut is_abs = false;
    let mut stack: Vec<OsString> = Vec::new();
    let push_parent = |stack: &mut Vec<OsString>, is_abs: bool| {
        if stack.last().is_some_and(|last| last != "..") {
            stack.pop();
        } else if !is_abs {
            stack.push(OsString::from(".."));
        }
    };
    for comp in parent_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .components()
    {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::ParentDir => push_parent(&mut stack, is_abs),
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    for seg in specifier.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => push_parent(&mut stack, is_abs),
            normal => stack.push(OsString::from(normal)),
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
    out.extend(stack);
    Some(out)
}
