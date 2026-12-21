use serde::{Deserialize, Serialize};

use super::blake3_hash::{Blake3Hash, Blake3Hasher, blake3_hash, blake3_hash_postcard};
use super::error::IntegrityError;

const LEDGER_DOMAIN_SEPARATOR: &[u8] = b"cordis:integrity:ledger:v1\0";

/// A single hash-chained entry in an [`IntegrityLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// Zero-based monotonically increasing sequence number.
    pub seq: u64,
    /// The `entry_hash` of the previous entry, or [`Blake3Hash::ZERO`] for `seq == 0`.
    pub prev_hash: Blake3Hash,
    /// BLAKE3 digest of the transition or artifact payload.
    pub payload_hash: Blake3Hash,
    /// Domain label describing the entry kind (e.g., `"journal.set"`, `"backup.create"`).
    pub kind: String,
    /// Domain-separated BLAKE3 digest binding `(seq, prev_hash, payload_hash, kind)`.
    pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
    /// Compute the canonical domain-separated BLAKE3 hash for a ledger entry.
    pub fn compute_entry_hash(
        seq: u64,
        prev_hash: &Blake3Hash,
        payload_hash: &Blake3Hash,
        kind: &str,
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(LEDGER_DOMAIN_SEPARATOR)
            .update(&seq.to_le_bytes())
            .update(prev_hash.as_bytes())
            .update(payload_hash.as_bytes())
            .update_len_prefixed(kind.as_bytes());
        hasher.finalize()
    }

    /// Recompute and check whether `self.entry_hash` matches this entry's fields.
    #[must_use]
    pub fn verify_hash(&self) -> bool {
        Self::compute_entry_hash(self.seq, &self.prev_hash, &self.payload_hash, &self.kind)
            == self.entry_hash
    }
}

/// Append-only, `postcard`-serializable BLAKE3 hash chain for verifiable audit trails.
///
/// - **Append**: O(1)
/// - **Head query**: O(1)
/// - **Indexed lookup by `seq`**: O(1)
/// - **Full chain verification**: O(n)
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IntegrityLedger {
    entries: Vec<LedgerEntry>,
}

/// Alias for [`IntegrityLedger`] emphasizing its hash-chain structure.
pub type HashChain = IntegrityLedger;

impl IntegrityLedger {
    /// Create an empty ledger with head [`Blake3Hash::ZERO`].
    #[inline]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Construct a ledger from raw entries without verifying them.
    ///
    /// Call [`Self::verify`] before trusting entries constructed this way.
    #[inline]
    pub fn from_entries_unverified(entries: Vec<LedgerEntry>) -> Self {
        Self { entries }
    }

    /// Append a new entry with precomputed `payload_hash` in O(1) time.
    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head();
        let kind = kind.into();
        let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
        self.entries.push(LedgerEntry {
            seq,
            prev_hash,
            payload_hash,
            kind,
            entry_hash,
        });
        self.entries
            .last()
            .expect("entry was just pushed to ledger")
    }

    /// Hash raw `payload` bytes with BLAKE3 and append a new ledger entry in O(1) chain time.
    pub fn append_bytes(&mut self, kind: impl Into<String>, payload: &[u8]) -> &LedgerEntry {
        self.append(kind, blake3_hash(payload))
    }

    /// Serialize `payload` with `postcard`, hash it with BLAKE3, and append a new ledger entry.
    pub fn append_postcard<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        payload: &T,
    ) -> Result<&LedgerEntry, IntegrityError> {
        let payload_hash = blake3_hash_postcard(payload)?;
        Ok(self.append(kind, payload_hash))
    }

    /// Return the current head digest in O(1) time ([`Blake3Hash::ZERO`] if empty).
    #[inline]
    pub fn head(&self) -> Blake3Hash {
        self.entries
            .last()
            .map_or(Blake3Hash::ZERO, |entry| entry.entry_hash)
    }

    /// Return the most recent [`LedgerEntry`] in O(1) time, if non-empty.
    #[inline]
    pub fn head_entry(&self) -> Option<&LedgerEntry> {
        self.entries.last()
    }

    /// Return the entry at sequence number `seq` in O(1) time.
    #[inline]
    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
        usize::try_from(seq)
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }

    /// Borrow all ledger entries in sequence order.
    #[inline]
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    /// Consume the ledger and return its raw entries.
    #[inline]
    pub fn into_entries(self) -> Vec<LedgerEntry> {
        self.entries
    }

    /// Number of entries in the ledger.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the ledger contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify the entire hash chain from genesis to head in O(n) time.
    pub fn verify(&self) -> Result<(), IntegrityError> {
        let mut expected_prev = Blake3Hash::ZERO;
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_seq = index as u64;
            if entry.seq != expected_seq {
                return Err(IntegrityError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(IntegrityError::BrokenLink {
                    index,
                    expected: expected_prev,
                    actual: entry.prev_hash,
                });
            }
            let computed = LedgerEntry::compute_entry_hash(
                entry.seq,
                &entry.prev_hash,
                &entry.payload_hash,
                &entry.kind,
            );
            if entry.entry_hash != computed {
                return Err(IntegrityError::EntryHashMismatch {
                    index,
                    expected: computed,
                    actual: entry.entry_hash,
                });
            }
            expected_prev = entry.entry_hash;
        }
        Ok(())
    }

    /// Serialize this ledger to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    /// Deserialize a ledger from binary `postcard` bytes and verify its entire hash chain.
    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (ledger, trailing): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(
                "unexpected trailing bytes after ledger".to_string(),
            ));
        }
        ledger.verify()?;
        Ok(ledger)
    }
}
