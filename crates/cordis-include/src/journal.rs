use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, blake3_hash_postcard,
};
use serde::{Deserialize, Serialize};

use cordis_spec::value::{ConfigValue, DiagnosticWarning, PathSegment, deep_equal};

const LTHASH_LANES: usize = 1024;
const LTHASH_BYTES: usize = LTHASH_LANES * 2;
const JOURNAL_ENTRY_DOMAIN: &[u8] = b"cordis:config:journal:entry:v2\0";
const JOURNAL_STATE_DOMAIN: &[u8] = b"cordis:config:journal:state:v2\0";
const JOURNAL_XOF_CONTEXT: &str = "cordis:config:journal:lthash16:v2";

#[doc(hidden)]
pub fn hash_journal_entry(id: &str, record: &JournalRecord) -> Result<Blake3Hash, IntegrityError> {
    let record_digest = blake3_hash_postcard(record)?;
    let mut hasher = Blake3Hasher::new();
    hasher
        .update(JOURNAL_ENTRY_DOMAIN)
        .update_len_prefixed(id.as_bytes())
        .update(record_digest.as_bytes());
    Ok(hasher.finalize())
}

#[inline]
fn expand_entry_lanes(entry_digest: &Blake3Hash, out: &mut [u8; LTHASH_BYTES]) {
    let mut hasher = Blake3Hasher::new_derive_key(JOURNAL_XOF_CONTEXT);
    hasher.update(entry_digest.as_bytes());
    hasher.finalize_xof_into(out);
}

/// Incremental 1024-lane `u16` wrapping-addition BLAKE3-XOF homomorphic accumulator.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct LtHash16 {
    lanes: Option<Box<[u16; LTHASH_LANES]>>,
    count: u64,
}

impl LtHash16 {
    #[doc(hidden)]
    #[inline]
    pub fn add(&mut self, entry_digest: &Blake3Hash) {
        let mut buf = [0u8; LTHASH_BYTES];
        expand_entry_lanes(entry_digest, &mut buf);
        let lanes = self
            .lanes
            .get_or_insert_with(|| Box::new([0u16; LTHASH_LANES]));
        let (chunks, _) = buf.as_chunks::<2>();
        for (lane, &pair) in lanes.iter_mut().zip(chunks.iter()) {
            *lane = lane.wrapping_add(u16::from_le_bytes(pair));
        }
        self.count += 1;
    }

    #[inline]
    fn sub(&mut self, entry_digest: &Blake3Hash) {
        let mut buf = [0u8; LTHASH_BYTES];
        expand_entry_lanes(entry_digest, &mut buf);
        if let Some(lanes) = self.lanes.as_mut() {
            let (chunks, _) = buf.as_chunks::<2>();
            for (lane, &pair) in lanes.iter_mut().zip(chunks.iter()) {
                *lane = lane.wrapping_sub(u16::from_le_bytes(pair));
            }
        }
        self.count = self.count.saturating_sub(1);
    }

    #[doc(hidden)]
    #[inline]
    pub fn state_hash(&self) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(JOURNAL_STATE_DOMAIN)
            .update(&self.count.to_le_bytes());
        if let Some(lanes) = &self.lanes {
            let mut buf = [0u8; LTHASH_BYTES];
            let (chunks, _) = buf.as_chunks_mut::<2>();
            for (slot, &lane) in chunks.iter_mut().zip(lanes.iter()) {
                *slot = lane.to_le_bytes();
            }
            hasher.update(&buf);
        } else {
            hasher.update(&[0u8; LTHASH_BYTES]);
        }
        hasher.finalize()
    }
}

#[doc(hidden)]
pub fn verify_journal_entries<'a>(
    entries: impl Iterator<Item = (&'a str, &'a JournalRecord)>,
    ledger: &IntegrityLedger,
) -> Result<(), IntegrityError> {
    ledger.verify()?;
    let mut acc = LtHash16::default();
    let mut seen = HashSet::with_capacity(entries.size_hint().0);
    let mut duplicate = false;
    for (id, record) in entries {
        if !seen.insert(id) {
            duplicate = true;
        }
        let digest = hash_journal_entry(id, record)?;
        acc.add(&digest);
    }
    match ledger.head_entry() {
        None => {
            if acc.count > 0 {
                return Err(IntegrityError::Serialization(
                    "non-empty journal has empty integrity ledger".to_string(),
                ));
            }
        }
        Some(head) => {
            let actual = acc.state_hash();
            if duplicate || actual != head.payload_hash {
                let reported = if actual == head.payload_hash {
                    Blake3Hash::ZERO
                } else {
                    actual
                };
                return Err(IntegrityError::DigestMismatch {
                    label: "journal entries".to_string(),
                    expected: head.payload_hash,
                    actual: reported,
                });
            }
        }
    }
    Ok(())
}

/// Target parent group for an upsert journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParentTarget {
    /// Entry stays in its current parent (`undefined` in JS).
    Unchanged,
    /// Root list (`null` in JS).
    Root,
    /// Specific group id (`string` in JS).
    Group(String),
}

impl ParentTarget {
    #[inline]
    pub fn as_option(&self) -> Option<Option<&str>> {
        match self {
            ParentTarget::Unchanged => None,
            ParentTarget::Root => Some(None),
            ParentTarget::Group(id) => Some(Some(id.as_str())),
        }
    }
}

/// A single key mutation in a journal upsert record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ChangeValue {
    /// Key is deleted (`undefined` in JS).
    Delete,
    /// Key is set to the given value.
    Set(ConfigValue),
}

/// One change that has not reached the file yet, keyed by entry id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JournalRecord {
    Remove,
    Upsert {
        /// The entry was created at runtime and is not in the file yet.
        created: bool,
        /// The group to place the entry in, or `Unchanged` when it stays in its current parent.
        parent: ParentTarget,
        /// Target sibling index within `parent`.
        ///
        /// When `parent` is `ParentTarget::Unchanged` (or matches the entry's current parent),
        /// `None` means no position change, while `Some(pos)` triggers a same-parent sibling
        /// reorder to index `pos` (clamped to the sibling list; use `Some(usize::MAX)` to move
        /// to the end). When transferring to a different parent or creating a new entry, `None`
        /// appends at the end.
        position: Option<usize>,
        /// Ordered changed keys.
        changes: Vec<(String, ChangeValue)>,
    },
}

#[derive(Debug, Clone)]
struct JournalSlot {
    entry: Option<(String, JournalRecord)>,
    committed_digest: Option<Blake3Hash>,
    dirty: bool,
    field_index: Option<HashMap<String, usize>>,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Clone)]
struct CommittedSnapshot {
    acc: LtHash16,
    ledger: IntegrityLedger,
    slot_digests: Vec<(usize, Option<Blake3Hash>)>,
}

/// Borrowed insertion-ordered view over a [`Journal`]'s live entries.
#[derive(Debug, Clone, Copy)]
pub struct JournalEntries<'a> {
    journal: &'a Journal,
}

impl<'a> JournalEntries<'a> {
    /// Returns an iterator yielding `(&String, &JournalRecord)` in insertion order.
    #[inline]
    pub fn iter(&self) -> JournalEntriesIter<'a> {
        JournalEntriesIter {
            slots: &self.journal.slots,
            front: self.journal.head,
            back: self.journal.tail,
            remaining: self.journal.len,
        }
    }

    /// Returns the number of live entries in the journal.
    #[inline]
    pub fn len(&self) -> usize {
        self.journal.len
    }

    /// Returns `true` if the journal contains no live entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.journal.len == 0
    }
}

impl<'a> IntoIterator for JournalEntries<'a> {
    type Item = (&'a String, &'a JournalRecord);
    type IntoIter = JournalEntriesIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Insertion-ordered iterator over live entries in a [`Journal`].
#[derive(Debug, Clone)]
pub struct JournalEntriesIter<'a> {
    slots: &'a [JournalSlot],
    front: Option<usize>,
    back: Option<usize>,
    remaining: usize,
}

impl<'a> Iterator for JournalEntriesIter<'a> {
    type Item = (&'a String, &'a JournalRecord);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let idx = self.front?;
        let slot = self.slots.get(idx)?;
        self.remaining -= 1;
        self.front = if self.remaining == 0 {
            self.back = None;
            None
        } else {
            slot.next
        };
        slot.entry.as_ref().map(|(k, v)| (k, v))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for JournalEntriesIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl DoubleEndedIterator for JournalEntriesIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let idx = self.back?;
        let slot = self.slots.get(idx)?;
        self.remaining -= 1;
        self.back = if self.remaining == 0 {
            self.front = None;
            None
        } else {
            slot.prev
        };
        slot.entry.as_ref().map(|(k, v)| (k, v))
    }
}

struct SerializeJournalEntries<'a>(JournalEntries<'a>);

impl Serialize for SerializeJournalEntries<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for pair in self.0.iter() {
            seq.serialize_element(&pair)?;
        }
        seq.end()
    }
}

/// Insertion-ordered journal mapping entry id -> `JournalRecord`, backed by a
/// BLAKE3 hash-chained [`IntegrityLedger`] of transitions.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    slots: Vec<JournalSlot>,
    head: Option<usize>,
    tail: Option<usize>,
    free_head: Option<usize>,
    len: usize,
    index: HashMap<String, usize>,
    acc: LtHash16,
    ledger: IntegrityLedger,
    dirty_slots: Vec<usize>,
    pending_removals: Vec<Blake3Hash>,
    pending_kind: Option<&'static str>,
    committed_cache: OnceLock<CommittedSnapshot>,
}

#[derive(Deserialize)]
#[serde(rename = "Journal")]
struct JournalWire {
    entries: Vec<(String, JournalRecord)>,
    ledger: IntegrityLedger,
}

impl PartialEq for Journal {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.entries().iter().eq(other.entries().iter())
    }
}

impl Serialize for Journal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Journal", 2)?;
        state.serialize_field("entries", &SerializeJournalEntries(self.entries()))?;
        state.serialize_field("ledger", self.ledger())?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Journal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = JournalWire::deserialize(deserializer)?;
        Self::verify_and_build_journal(wire.entries, wire.ledger).map_err(|err| {
            serde::de::Error::custom(format!(
                "journal integrity ledger verification failed: {err}"
            ))
        })
    }
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    fn verify_and_build_journal(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<Self, IntegrityError> {
        ledger.verify()?;
        let mut slots = Vec::with_capacity(entries.len());
        let mut head = None;
        let mut tail = None;
        let mut len = 0usize;
        let mut index = HashMap::with_capacity(entries.len());
        let mut acc = LtHash16::default();
        let mut duplicate = false;

        for (id, record) in entries {
            let digest = hash_journal_entry(&id, &record)?;
            acc.add(&digest);
            let idx = slots.len();
            let prev = tail;
            slots.push(JournalSlot {
                entry: Some((id.clone(), record)),
                committed_digest: Some(digest),
                dirty: false,
                field_index: None,
                prev,
                next: None,
            });
            if let Some(prev_idx) = prev {
                slots[prev_idx].next = Some(idx);
            } else {
                head = Some(idx);
            }
            tail = Some(idx);
            if index.insert(id, idx).is_some() {
                duplicate = true;
            }
            len += 1;
        }

        match ledger.head_entry() {
            None => {
                if acc.count > 0 {
                    return Err(IntegrityError::Serialization(
                        "non-empty journal has empty integrity ledger".to_string(),
                    ));
                }
            }
            Some(head_entry) => {
                let actual = acc.state_hash();
                if duplicate || actual != head_entry.payload_hash {
                    let reported = if actual == head_entry.payload_hash {
                        Blake3Hash::ZERO
                    } else {
                        actual
                    };
                    return Err(IntegrityError::DigestMismatch {
                        label: "journal entries".to_string(),
                        expected: head_entry.payload_hash,
                        actual: reported,
                    });
                }
            }
        }

        Ok(Self {
            slots,
            head,
            tail,
            free_head: None,
            len,
            index,
            acc,
            ledger,
            dirty_slots: Vec::new(),
            pending_removals: Vec::new(),
            pending_kind: None,
            committed_cache: OnceLock::new(),
        })
    }

    #[doc(hidden)]
    pub fn from_parts(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<Self, IntegrityError> {
        let mut slots = Vec::with_capacity(entries.len());
        let mut index = HashMap::with_capacity(entries.len());
        let mut head = None;
        let mut tail = None;
        let mut len = 0usize;
        let mut acc = LtHash16::default();
        for (id, record) in entries {
            let digest = hash_journal_entry(&id, &record)?;
            let idx = slots.len();
            let prev = tail;
            slots.push(JournalSlot {
                entry: Some((id.clone(), record)),
                committed_digest: Some(digest),
                dirty: false,
                field_index: None,
                prev,
                next: None,
            });
            if let Some(prev_idx) = prev {
                slots[prev_idx].next = Some(idx);
            } else {
                head = Some(idx);
            }
            tail = Some(idx);
            index.insert(id, idx);
            len += 1;
            acc.add(&digest);
        }
        Ok(Self {
            slots,
            head,
            tail,
            free_head: None,
            len,
            index,
            acc,
            ledger,
            dirty_slots: Vec::new(),
            pending_removals: Vec::new(),
            pending_kind: None,
            committed_cache: OnceLock::new(),
        })
    }

    #[doc(hidden)]
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[doc(hidden)]
    #[inline]
    pub fn field_index_len(&self, id: &str) -> Option<usize> {
        let &slot_idx = self.index.get(id)?;
        self.slots[slot_idx].field_index.as_ref().map(HashMap::len)
    }

    #[doc(hidden)]
    #[inline]
    pub fn raw_ledger_len(&self) -> usize {
        self.ledger.len()
    }

    #[doc(hidden)]
    pub fn tamper_entry_unhashed(&mut self, id: &str, record: JournalRecord) {
        if let Some(&slot_idx) = self.index.get(id) {
            self.slots[slot_idx].entry = Some((id.to_owned(), record));
        }
    }

    fn take_entries(&mut self) -> Vec<(String, JournalRecord)> {
        self.adopt_committed_cache();
        let mut out = Vec::with_capacity(self.len);
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let Some(slot) = self.slots.get_mut(idx) else {
                break;
            };
            cursor = slot.next;
            if let Some(pair) = slot.entry.take() {
                out.push(pair);
            }
        }
        self.slots.clear();
        self.head = None;
        self.tail = None;
        self.free_head = None;
        self.len = 0;
        self.index.clear();
        self.acc = LtHash16::default();
        self.dirty_slots.clear();
        self.pending_removals.clear();
        self.pending_kind = None;
        out
    }

    #[inline]
    fn is_dirty(&self) -> bool {
        self.pending_kind.is_some()
            || !self.dirty_slots.is_empty()
            || !self.pending_removals.is_empty()
    }

    #[inline]
    fn mark_slot_dirty(&mut self, slot_idx: usize) {
        if !self.slots[slot_idx].dirty {
            self.slots[slot_idx].dirty = true;
            self.dirty_slots.push(slot_idx);
        }
    }

    fn adopt_committed_cache(&mut self) {
        if let Some(snapshot) = self.committed_cache.take() {
            self.acc = snapshot.acc;
            self.ledger = snapshot.ledger;
            for (idx, digest) in snapshot.slot_digests {
                if let Some(slot) = self.slots.get_mut(idx) {
                    slot.committed_digest = digest;
                    slot.dirty = false;
                }
            }
            self.dirty_slots.clear();
            self.pending_removals.clear();
            self.pending_kind = None;
        }
    }

    fn materialize_committed(&self) -> Option<&CommittedSnapshot> {
        if !self.is_dirty() {
            return None;
        }
        Some(self.committed_cache.get_or_init(|| {
            let mut acc = self.acc.clone();
            for old_digest in &self.pending_removals {
                acc.sub(old_digest);
            }
            let mut slot_digests = Vec::with_capacity(self.dirty_slots.len());
            for &idx in &self.dirty_slots {
                let slot = &self.slots[idx];
                if let Some(old_digest) = slot.committed_digest.as_ref() {
                    acc.sub(old_digest);
                }
                let new_digest = if let Some((id, record)) = slot.entry.as_ref() {
                    let digest = hash_journal_entry(id, record)
                        .expect("journal entry postcard serialization failed");
                    acc.add(&digest);
                    Some(digest)
                } else {
                    None
                };
                slot_digests.push((idx, new_digest));
            }
            let mut ledger = self.ledger.clone();
            let kind = self.pending_kind.unwrap_or("journal.set");
            ledger.append(kind, acc.state_hash());
            CommittedSnapshot {
                acc,
                ledger,
                slot_digests,
            }
        }))
    }

    fn append_ledger_state(&mut self, kind: &'static str) {
        let payload_hash = self.acc.state_hash();
        self.ledger.append(kind, payload_hash);
    }

    /// Flush any pending dirty slot mutations into the incremental `LtHash16` accumulator
    /// and append a single coalesced BLAKE3 hash-chained entry to the integrity ledger.
    pub fn flush(&mut self) {
        self.adopt_committed_cache();
        if !self.is_dirty() {
            return;
        }
        for old_digest in self.pending_removals.drain(..) {
            self.acc.sub(&old_digest);
        }
        for idx in self.dirty_slots.drain(..) {
            let slot = &mut self.slots[idx];
            slot.dirty = false;
            if let Some(old_digest) = slot.committed_digest.take() {
                self.acc.sub(&old_digest);
            }
            if let Some((id, record)) = slot.entry.as_ref() {
                let new_digest = hash_journal_entry(id, record)
                    .expect("journal entry postcard serialization failed");
                self.acc.add(&new_digest);
                slot.committed_digest = Some(new_digest);
            }
        }
        let kind = self.pending_kind.take().unwrap_or("journal.set");
        self.append_ledger_state(kind);
    }

    /// Borrow the verifiable BLAKE3 hash-chain ledger recording journal transitions.
    #[inline]
    pub fn ledger(&self) -> &IntegrityLedger {
        match self.materialize_committed() {
            Some(snapshot) => &snapshot.ledger,
            None => &self.ledger,
        }
    }

    /// Return the current BLAKE3 head digest of the journal's integrity ledger in O(1) time
    /// once clean (or after flushing any pending dirty slots).
    #[inline]
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger().head()
    }

    /// Borrow all journal entries in insertion order.
    #[inline]
    pub fn entries(&self) -> JournalEntries<'_> {
        JournalEntries { journal: self }
    }

    /// Consume the journal and return its insertion-ordered entries.
    #[inline]
    pub fn into_entries(mut self) -> Vec<(String, JournalRecord)> {
        self.take_entries()
    }

    /// Verify the journal's incremental `LtHash16` accumulator against the integrity ledger head
    /// in O(1) time once clean (flushing any pending dirty slots first) without re-hashing
    /// historical ledger entries or re-serializing clean live entries.
    pub fn verify_head(&self) -> Result<(), IntegrityError> {
        let (acc, ledger) = match self.materialize_committed() {
            Some(snapshot) => (&snapshot.acc, &snapshot.ledger),
            None => (&self.acc, &self.ledger),
        };
        match ledger.head_entry() {
            None => {
                if self.len > 0 || acc.count > 0 {
                    return Err(IntegrityError::Serialization(
                        "non-empty journal has empty integrity ledger".to_string(),
                    ));
                }
            }
            Some(head) => {
                let actual = acc.state_hash();
                if actual != head.payload_hash || acc.count != self.len as u64 {
                    let reported = if actual == head.payload_hash {
                        Blake3Hash::ZERO
                    } else {
                        actual
                    };
                    return Err(IntegrityError::DigestMismatch {
                        label: "journal entries".to_string(),
                        expected: head.payload_hash,
                        actual: reported,
                    });
                }
            }
        }
        Ok(())
    }

    /// Verify the journal's BLAKE3 hash-chain ledger and canonical entries state digest in O(n) time.
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        verify_journal_entries(
            self.entries().iter().map(|(k, v)| (k.as_str(), v)),
            self.ledger(),
        )
    }

    /// Serialize this journal (including its BLAKE3 hash-chain ledger) to binary `postcard`.
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    /// Deserialize a journal from binary `postcard` bytes, rejecting trailing bytes or
    /// any tampered/broken BLAKE3 hash chain or state digest mismatch.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (wire, trailing): (JournalWire, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(
                "unexpected trailing bytes after journal".to_string(),
            ));
        }
        Self::verify_and_build_journal(wire.entries, wire.ledger)
    }

    #[inline]
    pub fn get(&self, id: &str) -> Option<&JournalRecord> {
        let &slot_idx = self.index.get(id)?;
        self.slots
            .get(slot_idx)
            .and_then(|slot| slot.entry.as_ref())
            .map(|(_, v)| v)
    }

    pub fn set(&mut self, id: impl Into<String>, record: JournalRecord) {
        self.adopt_committed_cache();
        let id = id.into();
        if let Some(&slot_idx) = self.index.get(&id) {
            let slot = &mut self.slots[slot_idx];
            slot.field_index = None;
            if let Some((_, existing)) = slot.entry.as_mut() {
                *existing = record;
            }
            self.mark_slot_dirty(slot_idx);
        } else {
            let prev = self.tail;
            let slot_idx = if let Some(free_idx) = self.free_head {
                self.free_head = self.slots[free_idx].next;
                let was_dirty = self.slots[free_idx].dirty;
                self.slots[free_idx] = JournalSlot {
                    entry: Some((id.clone(), record)),
                    committed_digest: None,
                    dirty: was_dirty,
                    field_index: None,
                    prev,
                    next: None,
                };
                free_idx
            } else {
                let idx = self.slots.len();
                self.slots.push(JournalSlot {
                    entry: Some((id.clone(), record)),
                    committed_digest: None,
                    dirty: false,
                    field_index: None,
                    prev,
                    next: None,
                });
                idx
            };
            if let Some(prev_idx) = prev {
                self.slots[prev_idx].next = Some(slot_idx);
            } else {
                self.head = Some(slot_idx);
            }
            self.tail = Some(slot_idx);
            self.index.insert(id, slot_idx);
            self.len += 1;
            self.mark_slot_dirty(slot_idx);
        }
        self.pending_kind = Some("journal.set");
    }

    /// Merge `record` into the existing slot for `id` in place (or insert/delete as needed),
    /// preserving exact [`merge_records`] semantics while maintaining an optional per-slot
    /// field index once `changes.len() > 8` for O(1) amortized incremental updates.
    pub fn merge(&mut self, id: &str, record: JournalRecord) {
        self.adopt_committed_cache();
        let Some(&slot_idx) = self.index.get(id) else {
            self.set(id.to_string(), record);
            return;
        };
        let should_delete = {
            let slot = &mut self.slots[slot_idx];
            let Some((_, existing)) = slot.entry.as_mut() else {
                self.set(id.to_string(), record);
                return;
            };
            match (existing, record) {
                (JournalRecord::Upsert { created: true, .. }, JournalRecord::Remove) => true,
                (existing_rec, JournalRecord::Remove) => {
                    *existing_rec = JournalRecord::Remove;
                    slot.field_index = None;
                    false
                }
                (
                    existing_rec @ JournalRecord::Remove,
                    JournalRecord::Upsert {
                        parent,
                        position,
                        changes,
                        ..
                    },
                ) => {
                    *existing_rec = JournalRecord::Upsert {
                        created: false,
                        parent,
                        position,
                        changes,
                    };
                    slot.field_index = None;
                    false
                }
                (
                    JournalRecord::Upsert {
                        parent: older_parent,
                        position: older_position,
                        changes: older_changes,
                        ..
                    },
                    JournalRecord::Upsert {
                        parent: newer_parent,
                        position: newer_position,
                        changes: newer_changes,
                        ..
                    },
                ) => {
                    let relocated = newer_parent != ParentTarget::Unchanged;
                    if relocated {
                        *older_parent = newer_parent;
                    }
                    if relocated || newer_position.is_some() {
                        *older_position = newer_position;
                    }
                    if older_changes.is_empty() {
                        *older_changes = newer_changes;
                        slot.field_index = None;
                    } else if slot.field_index.is_none()
                        && older_changes.len() <= 8
                        && newer_changes.len() <= 8
                    {
                        for (k, v) in newer_changes {
                            if let Some((_, existing_val)) =
                                older_changes.iter_mut().find(|(ek, _)| ek == &k)
                            {
                                *existing_val = v;
                            } else {
                                older_changes.push((k, v));
                            }
                        }
                    } else {
                        let idx_map = slot.field_index.get_or_insert_with(|| {
                            let mut map =
                                HashMap::with_capacity(older_changes.len() + newer_changes.len());
                            for (pos, (k, _)) in older_changes.iter().enumerate() {
                                map.entry(k.clone()).or_insert(pos);
                            }
                            map
                        });
                        for (k, v) in newer_changes {
                            if let Some(&pos) = idx_map.get(&k) {
                                older_changes[pos].1 = v;
                            } else {
                                let pos = older_changes.len();
                                idx_map.insert(k.clone(), pos);
                                older_changes.push((k, v));
                            }
                        }
                    }
                    false
                }
            }
        };
        if should_delete {
            self.delete(id);
        } else {
            self.mark_slot_dirty(slot_idx);
            self.pending_kind = Some("journal.set");
        }
    }

    pub fn delete(&mut self, id: &str) -> bool {
        self.adopt_committed_cache();
        let Some(slot_idx) = self.index.remove(id) else {
            return false;
        };
        let (prev, next, committed_digest) = {
            let slot = &mut self.slots[slot_idx];
            slot.entry = None;
            slot.field_index = None;
            (slot.prev, slot.next, slot.committed_digest.take())
        };
        match prev {
            Some(prev_idx) => self.slots[prev_idx].next = next,
            None => self.head = next,
        }
        match next {
            Some(next_idx) => self.slots[next_idx].prev = prev,
            None => self.tail = prev,
        }
        self.slots[slot_idx].prev = None;
        self.slots[slot_idx].next = self.free_head;
        self.free_head = Some(slot_idx);
        self.len -= 1;
        if let Some(digest) = committed_digest {
            self.pending_removals.push(digest);
        }
        self.pending_kind = Some("journal.delete");
        true
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
}

/// Borrowed flattened view of an entry in a tree.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlatEntryRef<'a> {
    /// The id of the parent group, or `None` for the root list.
    pub parent: Option<&'a str>,
    pub position: usize,
    pub options: &'a ConfigValue,
}

/// Index every entry, group members included, by borrowed id without cloning nodes.
pub fn flatten_ref<'a>(data: &'a [ConfigValue]) -> HashMap<&'a str, FlatEntryRef<'a>> {
    let mut result = HashMap::new();
    flatten_ref_into(data, None, &mut result);
    result
}

/// Recursively index every entry in `data` by borrowed id into `result` without cloning nodes.
pub fn flatten_ref_into<'a>(
    data: &'a [ConfigValue],
    parent: Option<&'a str>,
    result: &mut HashMap<&'a str, FlatEntryRef<'a>>,
) {
    for (position, options) in data.iter().enumerate() {
        let (id, children) = options.spec_id_and_group_members();
        if let Some(entry_id) = id {
            if result.capacity() == 0 {
                result.reserve(data.len() - position);
            }
            result.insert(
                entry_id,
                FlatEntryRef {
                    parent,
                    position,
                    options,
                },
            );
        }
        if let Some(children) = children {
            result.reserve(children.len());
            flatten_ref_into(children, id, result);
        }
    }
}

/// Flattened snapshot of an entry in a tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlatEntry {
    /// The id of the parent group, or `None` for the root list.
    pub parent: Option<String>,
    pub position: usize,
    pub options: ConfigValue,
}

/// Index every entry, group members included, by id.
pub fn flatten(data: &[ConfigValue]) -> HashMap<String, FlatEntry> {
    let mut result = HashMap::new();
    flatten_into(data, None, &mut result);
    result
}

pub fn flatten_into(
    data: &[ConfigValue],
    parent: Option<&str>,
    result: &mut HashMap<String, FlatEntry>,
) {
    for (position, options) in data.iter().enumerate() {
        let (id, children) = options.spec_id_and_group_members();
        if let Some(entry_id) = id {
            if result.capacity() == 0 {
                result.reserve(data.len() - position);
            }
            result.insert(
                entry_id.to_owned(),
                FlatEntry {
                    parent: parent.map(str::to_owned),
                    position,
                    options: options.clone(),
                },
            );
        }
        if let Some(children) = children {
            result.reserve(children.len());
            flatten_into(children, id, result);
        }
    }
}

/// The index path of an entry in a list, entering group entries only.
pub fn find_entry(list: &[ConfigValue], id: &str) -> Option<Vec<PathSegment>> {
    for (index, options) in list.iter().enumerate() {
        if options.spec_id() == Some(id) {
            return Some(vec![PathSegment::Index(index)]);
        }
        if let Some(children) = options.group_members()
            && let Some(mut sub) = find_entry(children, id)
        {
            let mut path = Vec::with_capacity(sub.len() + 2);
            path.push(PathSegment::Index(index));
            path.push(PathSegment::Key("config".to_string()));
            path.append(&mut sub);
            return Some(path);
        }
    }
    None
}

/// Detach an entry by `id` from `data` (searching root and nested group members).
pub fn detach(
    data: &mut Vec<ConfigValue>,
    id: &str,
) -> Option<(ConfigValue, Option<String>, usize)> {
    detach_in_list(data, id, None)
}

fn detach_in_list(
    list: &mut Vec<ConfigValue>,
    id: &str,
    parent: Option<&str>,
) -> Option<(ConfigValue, Option<String>, usize)> {
    for idx in 0..list.len() {
        if list[idx].spec_id() == Some(id) {
            let removed = list.remove(idx);
            return Some((removed, parent.map(|s| s.to_string()), idx));
        }
        let child_parent = list[idx].spec_id().map(|s| s.to_string());
        if let Some(children) = list[idx].group_members_mut()
            && let Some(found) = detach_in_list(children, id, child_parent.as_deref())
        {
            return Some(found);
        }
    }
    None
}

/// Find a mutable reference to an entry by `id`, along with its parent group id.
pub fn find_entry_mut<'a>(
    list: &'a mut [ConfigValue],
    id: &str,
    parent: Option<&str>,
) -> Option<(&'a mut ConfigValue, Option<String>)> {
    for item in list.iter_mut() {
        if item.spec_id() == Some(id) {
            return Some((item, parent.map(|s| s.to_string())));
        }
        let child_parent = item.spec_id().map(|s| s.to_string());
        if let Some(children) = item.group_members_mut()
            && let Some(found) = find_entry_mut(children, id, child_parent.as_deref())
        {
            return Some(found);
        }
    }
    None
}

/// Find a mutable reference to the members vec of group `group_id`.
pub fn find_group_members_mut<'a>(
    list: &'a mut [ConfigValue],
    group_id: &str,
) -> Option<&'a mut Vec<ConfigValue>> {
    for item in list.iter_mut() {
        if item.spec_id() == Some(group_id) {
            return item.group_members_mut();
        }
        if let Some(children) = item.group_members_mut()
            && let Some(found) = find_group_members_mut(children, group_id)
        {
            return Some(found);
        }
    }
    None
}

/// Insert `options` under `parent` (a group id, or `None` for the root list)
/// at `position`, clamped to the length of the list. Returns `false` when
/// `parent` does not exist or is not a group.
pub fn place(
    data: &mut Vec<ConfigValue>,
    options: ConfigValue,
    parent: Option<&str>,
    position: Option<usize>,
) -> bool {
    let target_list = match parent {
        None => data,
        Some(group_id) => match find_group_members_mut(data, group_id) {
            Some(list) => list,
            None => return false,
        },
    };
    let pos = position.map_or(target_list.len(), |p| p.min(target_list.len()));
    target_list.insert(pos, options);
    true
}

/// Location of a tree node identified by its `spec_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeLoc {
    /// Parent group id, or `None` for the root list.
    parent: Option<String>,
    /// Index within the parent list.
    pos: usize,
}

/// Single-pass index mapping each `spec_id` to its parent group id and child position,
/// enabling O(depth) lookups, updates, removals, and transfers without full-tree DFS scans.
#[derive(Debug, Clone, Default)]
pub struct TreeIndex {
    nodes: HashMap<String, NodeLoc>,
    has_unindexed_groups: bool,
    tombstones: HashMap<Option<String>, Vec<usize>>,
}

fn find_entry_ref<'a>(list: &'a [ConfigValue], id: &str) -> Option<&'a ConfigValue> {
    for item in list {
        if item.spec_id() == Some(id) {
            return Some(item);
        }
        if let Some(children) = item.group_members()
            && let Some(found) = find_entry_ref(children, id)
        {
            return Some(found);
        }
    }
    None
}

impl TreeIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn build(data: &[ConfigValue]) -> Self {
        let mut index = Self {
            nodes: HashMap::with_capacity(data.len()),
            has_unindexed_groups: false,
            tombstones: HashMap::new(),
        };
        index.index_list(data, None);
        index
    }

    /// Clear all indexed nodes while retaining `HashMap` capacity and resetting unindexed-group tracking.
    #[inline]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.has_unindexed_groups = false;
        self.tombstones.clear();
    }

    #[doc(hidden)]
    #[inline]
    pub fn node_capacity(&self) -> usize {
        self.nodes.capacity()
    }

    #[inline]
    pub(crate) fn has_tombstones(&self) -> bool {
        !self.tombstones.is_empty()
    }

    #[doc(hidden)]
    #[inline]
    pub fn has_tombstones_in(&self, parent: Option<&str>) -> bool {
        self.tombstones
            .get(&parent.map(str::to_string))
            .is_some_and(|v| !v.is_empty())
    }

    #[inline]
    pub fn contains(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }

    #[inline]
    pub fn has_unindexed_groups(&self) -> bool {
        self.has_unindexed_groups
    }

    #[inline]
    pub fn parent_of(&self, id: &str) -> Option<Option<&str>> {
        self.nodes.get(id).map(|loc| loc.parent.as_deref())
    }

    #[inline]
    pub fn position_of(&self, id: &str) -> Option<usize> {
        self.nodes.get(id).map(|loc| loc.pos)
    }

    /// Walk up the indexed parent chain for `id` and return `(root_id, root_pos)`.
    pub fn root_ancestor(&self, id: &str) -> Option<(String, usize)> {
        let mut current = id;
        let max_depth = self.nodes.len();
        let mut steps = 0usize;
        while let Some(loc) = self.nodes.get(current) {
            steps += 1;
            if steps > max_depth {
                return None;
            }
            match loc.parent.as_deref() {
                Some(parent_id) => current = parent_id,
                None => return Some((current.to_owned(), loc.pos)),
            }
        }
        None
    }

    /// Return the root-list position of `root_id` if it is a top-level entry within `entries_len`.
    #[inline]
    pub fn root_pos(&self, root_id: &str, entries_len: usize) -> Option<usize> {
        let loc = self.nodes.get(root_id)?;
        if loc.parent.is_none() && loc.pos < entries_len {
            Some(loc.pos)
        } else {
            None
        }
    }

    #[inline]
    pub fn ids(&self) -> impl Iterator<Item = &String> {
        self.nodes.keys()
    }

    #[inline]
    pub(crate) fn mark_unindexed_group(&mut self) {
        self.has_unindexed_groups = true;
    }

    #[inline]
    pub(crate) fn set_node(&mut self, id: &str, parent: Option<&str>, pos: usize) {
        self.nodes.insert(
            id.to_string(),
            NodeLoc {
                parent: parent.map(str::to_string),
                pos,
            },
        );
    }

    #[inline]
    pub(crate) fn remove_node(&mut self, id: &str, parent: Option<&str>) {
        if let Some(loc) = self.nodes.get(id)
            && loc.parent.as_deref() == parent
        {
            self.nodes.remove(id);
        }
    }

    pub fn index_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for (pos, item) in list.iter().enumerate() {
            self.index_subtree(item, parent, pos);
        }
    }

    pub fn index_subtree(&mut self, item: &ConfigValue, parent: Option<&str>, pos: usize) {
        let id = item.spec_id();
        if let Some(id_str) = id {
            self.set_node(id_str, parent, pos);
        }
        if let Some(children) = item.group_members() {
            if id.is_some() {
                self.index_list(children, id);
            } else {
                self.has_unindexed_groups = true;
            }
        }
    }

    pub fn unindex_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for item in list {
            self.unindex_subtree(item, parent);
        }
    }

    pub fn unindex_subtree(&mut self, item: &ConfigValue, parent: Option<&str>) {
        let id = item.spec_id();
        if let Some(id_str) = id {
            self.remove_node(id_str, parent);
            if !self.tombstones.is_empty() {
                self.tombstones.remove(&Some(id_str.to_string()));
            }
        }
        if let Some(children) = item.group_members()
            && id.is_some()
        {
            self.unindex_list(children, id);
        }
    }

    fn path_to(&self, id: &str) -> Option<Vec<usize>> {
        let mut rev_path = Vec::with_capacity(4);
        let mut current = id;
        let max_depth = self.nodes.len();
        while let Some(loc) = self.nodes.get(current) {
            rev_path.push(loc.pos);
            if rev_path.len() > max_depth {
                return None;
            }
            match loc.parent.as_deref() {
                Some(parent_id) => current = parent_id,
                None => {
                    rev_path.reverse();
                    return Some(rev_path);
                }
            }
        }
        None
    }

    fn navigate_list_mut<'a>(
        data: &'a mut Vec<ConfigValue>,
        path: &[usize],
    ) -> Option<&'a mut Vec<ConfigValue>> {
        let mut list = data;
        for &idx in path {
            list = list.get_mut(idx)?.group_members_mut()?;
        }
        Some(list)
    }

    pub fn get_entry<'a>(&self, data: &'a [ConfigValue], id: &str) -> Option<&'a ConfigValue> {
        if let Some(loc) = self.nodes.get(id)
            && loc.parent.is_none()
        {
            if let Some(item) = data.get(loc.pos)
                && item.spec_id() == Some(id)
            {
                return Some(item);
            }
            return if self.has_unindexed_groups {
                find_entry_ref(data, id)
            } else {
                None
            };
        }
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get(idx)?.group_members()?;
            }
            let item = list.get(*path.last()?)?;
            if item.spec_id() == Some(id) {
                return Some(item);
            }
        }
        if self.has_unindexed_groups {
            return find_entry_ref(data, id);
        }
        None
    }

    pub fn get_entry_mut<'a>(
        &self,
        data: &'a mut [ConfigValue],
        id: &str,
    ) -> Option<&'a mut ConfigValue> {
        if let Some(loc) = self.nodes.get(id)
            && loc.parent.is_none()
        {
            let item = data.get_mut(loc.pos)?;
            return (item.spec_id() == Some(id)).then_some(item);
        }
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get_mut(idx)?.group_members_mut()?.as_mut_slice();
            }
            let item = list.get_mut(*path.last()?)?;
            return (item.spec_id() == Some(id)).then_some(item);
        }
        if self.has_unindexed_groups {
            return find_entry_mut(data, id, None).map(|(entry, _)| entry);
        }
        None
    }

    pub fn get_group_members_mut<'a>(
        &self,
        data: &'a mut [ConfigValue],
        group_id: &str,
    ) -> Option<&'a mut Vec<ConfigValue>> {
        self.get_entry_mut(data, group_id)?.group_members_mut()
    }

    fn update_sibling_positions(
        &mut self,
        siblings: &[ConfigValue],
        parent: Option<&str>,
        start_pos: usize,
    ) {
        for (offset, sib) in siblings.iter().enumerate() {
            if let Some(sib_id) = sib.spec_id()
                && let Some(loc) = self.nodes.get_mut(sib_id)
                && loc.parent.as_deref() == parent
            {
                loc.pos = start_pos + offset;
            }
        }
    }

    fn compact_list(
        &mut self,
        data: &mut Vec<ConfigValue>,
        parent: Option<&str>,
        dead_indices: Vec<usize>,
    ) {
        if dead_indices.is_empty() {
            return;
        }
        let target_list = match parent {
            None => data,
            Some(group_id) => match self.get_group_members_mut(data, group_id) {
                Some(list) => list,
                None => return,
            },
        };
        let len = target_list.len();
        let mut is_dead = vec![false; len];
        let mut any_dead = false;
        for idx in dead_indices {
            if idx < len {
                is_dead[idx] = true;
                any_dead = true;
            }
        }
        if !any_dead {
            return;
        }
        let mut write = 0usize;
        for (read, &dead) in is_dead.iter().enumerate() {
            if dead {
                continue;
            }
            if write != read {
                target_list.swap(write, read);
            }
            if let Some(sib_id) = target_list[write].spec_id()
                && let Some(loc) = self.nodes.get_mut(sib_id)
                && loc.parent.as_deref() == parent
            {
                loc.pos = write;
            }
            write += 1;
        }
        target_list.truncate(write);
    }

    /// Compact deferred tombstones for a single parent list in O(L) time.
    pub(crate) fn compact_parent(&mut self, data: &mut Vec<ConfigValue>, parent: Option<&str>) {
        if self.tombstones.is_empty() {
            return;
        }
        let key = parent.map(str::to_string);
        if let Some(dead_indices) = self.tombstones.remove(&key) {
            self.compact_list(data, parent, dead_indices);
        }
    }

    /// Compact all deferred tombstones across all parent lists in a single O(N) pass.
    #[doc(hidden)]
    pub fn compact(&mut self, data: &mut Vec<ConfigValue>) {
        if self.tombstones.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.tombstones);
        for (parent, dead_indices) in pending {
            self.compact_list(data, parent.as_deref(), dead_indices);
        }
    }

    /// Detach an entry by replacing its slot with a tombstone in O(1) without shifting
    /// trailing siblings. Call [`Self::compact`] before reading logical positions or
    /// exposing `data` externally.
    #[doc(hidden)]
    pub fn detach_deferred(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        if let Some(path) = self.path_to(id) {
            let parent = self.nodes.get(id)?.parent.clone();
            let pos = *path.last()?;
            let target_list = Self::navigate_list_mut(data, &path[..path.len() - 1])?;
            if target_list.get(pos).and_then(|v| v.spec_id()) == Some(id) {
                let removed = std::mem::replace(&mut target_list[pos], ConfigValue::Null);
                self.tombstones.entry(parent.clone()).or_default().push(pos);
                self.unindex_subtree(&removed, parent.as_deref());
                return Some((removed, parent, pos));
            }
        }
        if self.has_unindexed_groups {
            self.compact(data);
            return detach_in_list(data, id, None);
        }
        None
    }

    pub fn detach(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        if self.has_tombstones() {
            self.compact(data);
        }
        if let Some(path) = self.path_to(id) {
            let parent = self.nodes.get(id)?.parent.clone();
            let pos = *path.last()?;
            let target_list = Self::navigate_list_mut(data, &path[..path.len() - 1])?;
            if target_list.get(pos).and_then(|v| v.spec_id()) == Some(id) {
                let removed = target_list.remove(pos);
                self.update_sibling_positions(&target_list[pos..], parent.as_deref(), pos);
                self.unindex_subtree(&removed, parent.as_deref());
                return Some((removed, parent, pos));
            }
        }
        if self.has_unindexed_groups {
            return detach_in_list(data, id, None);
        }
        None
    }

    pub fn place(
        &mut self,
        data: &mut Vec<ConfigValue>,
        options: ConfigValue,
        parent: Option<&str>,
        position: Option<usize>,
    ) -> Result<usize, ConfigValue> {
        if position.is_some() && self.has_tombstones_in(parent) {
            self.compact_parent(data, parent);
        }
        let target_list = match parent {
            None => data,
            Some(group_id) => match self.get_group_members_mut(data, group_id) {
                Some(list) => list,
                None => return Err(options),
            },
        };
        let pos = position.map_or(target_list.len(), |p| p.min(target_list.len()));
        target_list.insert(pos, options);
        if pos + 1 < target_list.len() {
            self.update_sibling_positions(&target_list[pos + 1..], parent, pos + 1);
        }
        self.index_subtree(&target_list[pos], parent, pos);
        Ok(pos)
    }
}

/// Conflict reported during 3-way reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub id: String,
    pub reason: String,
}

/// The changed keys of `options` relative to `legacy`, excluding `id`.
pub fn diff_options(legacy: &ConfigValue, options: &ConfigValue) -> Vec<(String, ChangeValue)> {
    let mut changes = Vec::new();
    if let Some(legacy_entries) = legacy.as_object_ref() {
        for (k, old_val) in legacy_entries {
            if k == "id" {
                continue;
            }
            match options.get(k) {
                Some(new_val) if deep_equal(old_val, new_val) => {}
                Some(new_val) => changes.push((k.clone(), ChangeValue::Set(new_val.clone()))),
                None => changes.push((k.clone(), ChangeValue::Delete)),
            }
        }
    }
    if let Some(option_entries) = options.as_object_ref() {
        for (k, new_val) in option_entries {
            if k == "id" || legacy.has_field(k) {
                continue;
            }
            changes.push((k.clone(), ChangeValue::Set(new_val.clone())));
        }
    }
    changes
}

/// Fold a later record into an earlier one for the same entry.
pub fn merge_records(older: Option<JournalRecord>, newer: JournalRecord) -> Option<JournalRecord> {
    let Some(older) = older else {
        return Some(newer);
    };
    match (older, newer) {
        (JournalRecord::Upsert { created: true, .. }, JournalRecord::Remove) => None,
        (_, JournalRecord::Remove) => Some(JournalRecord::Remove),
        (
            JournalRecord::Remove,
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            },
        ) => Some(JournalRecord::Upsert {
            created: false,
            parent,
            position,
            changes,
        }),
        (
            JournalRecord::Upsert {
                created: older_created,
                parent: older_parent,
                position: older_position,
                changes: mut older_changes,
            },
            JournalRecord::Upsert {
                parent: newer_parent,
                position: newer_position,
                changes: newer_changes,
                ..
            },
        ) => {
            let relocated = newer_parent != ParentTarget::Unchanged;
            if older_changes.is_empty() {
                older_changes = newer_changes;
            } else if older_changes.len() <= 8 && newer_changes.len() <= 8 {
                for (k, v) in newer_changes {
                    if let Some((_, existing)) = older_changes.iter_mut().find(|(ek, _)| ek == &k) {
                        *existing = v;
                    } else {
                        older_changes.push((k, v));
                    }
                }
            } else {
                let mut index: HashMap<String, usize> =
                    HashMap::with_capacity(older_changes.len() + newer_changes.len());
                for (pos, (k, _)) in older_changes.iter().enumerate() {
                    index.entry(k.clone()).or_insert(pos);
                }
                for (k, v) in newer_changes {
                    if let Some(&pos) = index.get(&k) {
                        older_changes[pos].1 = v;
                    } else {
                        let pos = older_changes.len();
                        index.insert(k.clone(), pos);
                        older_changes.push((k, v));
                    }
                }
            }
            Some(JournalRecord::Upsert {
                created: older_created,
                parent: if relocated {
                    newer_parent
                } else {
                    older_parent
                },
                position: if relocated || newer_position.is_some() {
                    newer_position
                } else {
                    older_position
                },
                changes: older_changes,
            })
        }
    }
}

/// Merge a record into `journal` for `id` in place.
pub fn merge_journal(journal: &mut Journal, id: &str, record: JournalRecord) {
    journal.merge(id, record);
}

/// Apply key changes to `options`, respecting an optional key filter.
pub fn apply_changes<F>(options: &mut ConfigValue, changes: &[(String, ChangeValue)], mut filter: F)
where
    F: FnMut(&str) -> bool,
{
    for (key, value) in changes {
        if !filter(key) {
            continue;
        }
        match value {
            ChangeValue::Delete => {
                options.remove_field(key);
            }
            ChangeValue::Set(v) => {
                options.set_field(key.clone(), v.clone());
            }
        }
    }
}

/// Overlay a journal onto `data` in place, returning any warnings emitted.
/// `filter(id, key)` restricts which changes apply; `key` is `None` when asking
/// about the entry as a whole (creation, removal, transfer).
pub fn apply_journal<F>(
    data: &mut Vec<ConfigValue>,
    journal: &Journal,
    mut filter: F,
) -> Vec<DiagnosticWarning>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    let mut warnings = Vec::new();
    let mut tree_index = TreeIndex::build(data);

    for (id, record) in journal.entries() {
        if !filter(id, None) {
            continue;
        }
        match record {
            JournalRecord::Remove => {
                tree_index.detach_deferred(data, id);
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                let current_parent = tree_index.parent_of(id).map(|p| p.map(str::to_string));
                let entry_opt = if current_parent.is_some() {
                    let may_change_members =
                        changes.iter().any(|(k, _)| k == "config" || k == "name");
                    if may_change_members && tree_index.has_tombstones_in(Some(id)) {
                        tree_index.compact_parent(data, Some(id));
                    }
                    tree_index
                        .get_entry_mut(data, id)
                        .map(|entry| (entry, current_parent.flatten()))
                } else if tree_index.has_unindexed_groups() {
                    if tree_index.has_tombstones() {
                        tree_index.compact(data);
                    }
                    find_entry_mut(data, id, None)
                } else {
                    None
                };

                if let Some((entry, current_parent)) = entry_opt {
                    let may_change_members =
                        changes.iter().any(|(k, _)| k == "config" || k == "name");
                    if may_change_members && let Some(old_children) = entry.group_members() {
                        tree_index.unindex_list(old_children, Some(id));
                    }
                    apply_changes(entry, changes, |key| filter(id, Some(key)));
                    if may_change_members && let Some(new_children) = entry.group_members() {
                        tree_index.index_list(new_children, Some(id));
                    }
                    let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
                    let parent_changed = current_parent.as_deref() != target_parent;
                    if (parent_changed || position.is_some()) && tree_index.has_tombstones() {
                        tree_index.compact(data);
                    }
                    let position_changed = matches!(
                        (*position, tree_index.position_of(id)),
                        (Some(pos), Some(cur)) if pos != cur
                    );
                    if (parent_changed || position_changed)
                        && let Some((detached, old_parent, old_pos)) = tree_index.detach(data, id)
                        && let Err(detached) =
                            tree_index.place(data, detached, target_parent, *position)
                    {
                        warnings.push(DiagnosticWarning::new(
                            "cannot transfer entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        let _ =
                            tree_index.place(data, detached, old_parent.as_deref(), Some(old_pos));
                    }
                } else {
                    let mut options = ConfigValue::object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |key| filter(id, Some(key)));
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if tree_index
                        .place(data, options, target_parent, *position)
                        .is_err()
                    {
                        warnings.push(DiagnosticWarning::new(
                            "cannot place entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                    }
                }
            }
        }
    }
    tree_index.compact(data);
    warnings
}

/// Overlay `journal` onto `data` in place, verifying the journal's accumulator against
/// its integrity ledger head in O(1) and appending a BLAKE3 hash-chained `"journal.apply"`
/// transition to the ledger in O(1).
pub fn apply_journal_with_ledger<F>(
    data: &mut Vec<ConfigValue>,
    journal: &mut Journal,
    filter: F,
) -> Result<Vec<DiagnosticWarning>, IntegrityError>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    journal.flush();
    journal.verify_head()?;
    let warnings = apply_journal(data, journal, filter);
    journal.append_ledger_state("journal.apply");
    Ok(warnings)
}

trait FlatMap {
    fn get_ref(&self, id: &str) -> Option<FlatEntryRef<'_>>;
}

impl FlatMap for HashMap<String, FlatEntry> {
    #[inline]
    fn get_ref(&self, id: &str) -> Option<FlatEntryRef<'_>> {
        self.get(id).map(|entry| FlatEntryRef {
            parent: entry.parent.as_deref(),
            position: entry.position,
            options: &entry.options,
        })
    }
}

impl<'a> FlatMap for HashMap<&'a str, FlatEntryRef<'a>> {
    #[inline]
    fn get_ref(&self, id: &str) -> Option<FlatEntryRef<'_>> {
        self.get(id).copied()
    }
}

/// Three-way reconciliation of a journal against a new file state. The file
/// wins every conflict: conflicting keys are dropped from the journal so that
/// the tree follows the file, and each drop is reported.
pub fn reconcile<F>(
    journal: &mut Journal,
    base: &HashMap<String, FlatEntry>,
    theirs: &HashMap<String, FlatEntry>,
    file_owned: F,
) -> Vec<Conflict>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    reconcile_impl(
        journal,
        base,
        theirs,
        std::ptr::eq(base, theirs),
        file_owned,
    )
}

/// Borrowed three-way reconciliation of a journal against a new file state
/// without cloning flattened tree entries. Semantics are identical to [`reconcile`].
pub fn reconcile_ref<'a, F>(
    journal: &mut Journal,
    base: &HashMap<&'a str, FlatEntryRef<'a>>,
    theirs: &HashMap<&'a str, FlatEntryRef<'a>>,
    file_owned: F,
) -> Vec<Conflict>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    reconcile_impl(
        journal,
        base,
        theirs,
        std::ptr::eq(base, theirs),
        file_owned,
    )
}

/// Reconcile a journal against a single unchanged base tree indexed by reference.
///
/// Equivalent to `reconcile_ref(journal, base, base, file_owned)` while avoiding
/// duplicate map lookups and redundant equal-tree `deep_equal` comparisons.
#[doc(hidden)]
pub fn reconcile_same_base_ref<'a, F>(
    journal: &mut Journal,
    base: &HashMap<&'a str, FlatEntryRef<'a>>,
    file_owned: F,
) -> Vec<Conflict>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    reconcile_impl(journal, base, base, true, file_owned)
}

fn reconcile_impl<M, F>(
    journal: &mut Journal,
    base: &M,
    theirs: &M,
    same_base: bool,
    mut file_owned: F,
) -> Vec<Conflict>
where
    M: FlatMap,
    F: FnMut(&str, Option<&str>) -> bool,
{
    enum ReconcileOutcome {
        Keep { changed: bool },
        Remove,
    }

    let mut conflicts = Vec::new();
    journal.adopt_committed_cache();
    for old_digest in journal.pending_removals.drain(..) {
        journal.acc.sub(&old_digest);
    }
    journal.pending_kind = None;

    let mut cursor = journal.head;
    while let Some(idx) = cursor {
        let next_cursor = journal.slots[idx].next;

        let outcome = {
            let Some((ref id, ref mut record)) = journal.slots[idx].entry else {
                cursor = next_cursor;
                continue;
            };

            if !file_owned(id, None) {
                ReconcileOutcome::Keep { changed: false }
            } else {
                let (b, t) = if same_base {
                    let entry = base.get_ref(id);
                    (entry, entry)
                } else {
                    (base.get_ref(id), theirs.get_ref(id))
                };

                match record {
                    JournalRecord::Remove => match t {
                        None => {
                            // Already removed in file; drop from journal without conflict.
                            ReconcileOutcome::Remove
                        }
                        Some(t_entry) => {
                            if !same_base
                                && b.is_none_or(|b_entry| {
                                    !deep_equal(t_entry.options, b_entry.options)
                                })
                            {
                                conflicts.push(Conflict {
                                    id: id.clone(),
                                    reason: if b.is_some() {
                                        "modified in file, removed at runtime".to_string()
                                    } else {
                                        "added in file, removed at runtime".to_string()
                                    },
                                });
                                ReconcileOutcome::Remove
                            } else {
                                ReconcileOutcome::Keep { changed: false }
                            }
                        }
                    },
                    JournalRecord::Upsert {
                        created,
                        parent,
                        position,
                        changes,
                    } => {
                        if let Some(t_entry) = t {
                            let mut changed = false;
                            if *created {
                                *created = false;
                                changed = true;
                            }

                            if !same_base {
                                let prev_len = changes.len();
                                changes.retain(|(key, change_val)| {
                                    if !file_owned(id, Some(key)) {
                                        return true;
                                    }
                                    let bv = b.and_then(|entry| entry.options.get(key));
                                    let tv = t_entry.options.get(key);
                                    let bv_eq_tv = match (bv, tv) {
                                        (None, None) => true,
                                        (Some(x), Some(y)) => deep_equal(x, y),
                                        _ => false,
                                    };
                                    let tv_eq_ours = match (tv, change_val) {
                                        (None, ChangeValue::Delete) => true,
                                        (Some(x), ChangeValue::Set(y)) => deep_equal(x, y),
                                        _ => false,
                                    };
                                    if bv_eq_tv || tv_eq_ours {
                                        return true;
                                    }
                                    conflicts.push(Conflict {
                                        id: id.clone(),
                                        reason: format!(
                                            "key \"{key}\" modified both in file and at runtime"
                                        ),
                                    });
                                    false
                                });
                                if changes.len() != prev_len {
                                    changed = true;
                                }

                                if let Some(target_parent) = parent.as_option()
                                    && let Some(b_entry) = b
                                    && t_entry.parent != b_entry.parent
                                    && t_entry.parent != target_parent
                                {
                                    conflicts.push(Conflict {
                                        id: id.clone(),
                                        reason: "transferred both in file and at runtime"
                                            .to_string(),
                                    });
                                    *parent = ParentTarget::Unchanged;
                                    *position = None;
                                    changed = true;
                                }
                            }

                            let transferred = match parent.as_option() {
                                Some(target_parent) => target_parent != t_entry.parent,
                                None => false,
                            };

                            if !same_base
                                && !transferred
                                && let Some(target_pos) = *position
                                && let Some(b_entry) = b
                                && (t_entry.parent != b_entry.parent
                                    || t_entry.position != b_entry.position)
                                && t_entry.position != target_pos
                            {
                                conflicts.push(Conflict {
                                    id: id.clone(),
                                    reason: "reordered both in file and at runtime".to_string(),
                                });
                                *position = None;
                                changed = true;
                            }

                            let reordered =
                                position.is_some_and(|target_pos| target_pos != t_entry.position);
                            if !changes.is_empty() || transferred || reordered {
                                ReconcileOutcome::Keep { changed }
                            } else {
                                ReconcileOutcome::Remove
                            }
                        } else if b.is_some() {
                            conflicts.push(Conflict {
                                id: id.clone(),
                                reason: "removed in file, modified at runtime".to_string(),
                            });
                            ReconcileOutcome::Remove
                        } else {
                            // Created at runtime; nothing in the file to conflict with.
                            ReconcileOutcome::Keep { changed: false }
                        }
                    }
                }
            }
        };

        match outcome {
            ReconcileOutcome::Keep { changed } => {
                let slot = &mut journal.slots[idx];
                if changed || slot.dirty {
                    if changed {
                        slot.field_index = None;
                    }
                    slot.dirty = false;
                    if let Some(old_digest) = slot.committed_digest.take() {
                        journal.acc.sub(&old_digest);
                    }
                    if let Some((id, record)) = slot.entry.as_ref() {
                        let new_digest = hash_journal_entry(id, record)
                            .expect("journal entry postcard serialization failed");
                        journal.acc.add(&new_digest);
                        slot.committed_digest = Some(new_digest);
                    }
                }
            }
            ReconcileOutcome::Remove => {
                let (prev, next, removed_id, committed_digest) = {
                    let slot = &mut journal.slots[idx];
                    let removed_id = slot.entry.take().map(|(id, _)| id);
                    slot.field_index = None;
                    slot.dirty = false;
                    (
                        slot.prev,
                        slot.next,
                        removed_id,
                        slot.committed_digest.take(),
                    )
                };
                if let Some(id) = removed_id {
                    journal.index.remove(&id);
                }
                match prev {
                    Some(prev_idx) => journal.slots[prev_idx].next = next,
                    None => journal.head = next,
                }
                match next {
                    Some(next_idx) => journal.slots[next_idx].prev = prev,
                    None => journal.tail = prev,
                }
                journal.slots[idx].prev = None;
                journal.slots[idx].next = journal.free_head;
                journal.free_head = Some(idx);
                journal.len -= 1;
                if let Some(old_digest) = committed_digest {
                    journal.acc.sub(&old_digest);
                }
            }
        }

        cursor = next_cursor;
    }

    for dirty_idx in journal.dirty_slots.drain(..) {
        if let Some(slot) = journal.slots.get_mut(dirty_idx) {
            slot.dirty = false;
        }
    }

    journal.append_ledger_state("journal.reconcile");
    conflicts
}
