use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, blake3_hash_postcard,
};
use serde::{Deserialize, Serialize};

use crate::DiagnosticWarning;
use cordis_spec::value::{ConfigValue, PathSegment, deep_equal};

const LTHASH_LANES: usize = 1024;
const LTHASH_BYTES: usize = LTHASH_LANES * 2;
const JOURNAL_ENTRY_DOMAIN: &[u8] = b"cordis:config:journal:entry:v2\0";
const JOURNAL_STATE_DOMAIN: &[u8] = b"cordis:config:journal:state:v2\0";
const JOURNAL_XOF_CONTEXT: &str = "cordis:config:journal:lthash16:v2";

#[doc(hidden)]
pub fn hash_journal_entry(id: &str, record: &JournalRecord) -> Result<Blake3Hash, IntegrityError> {
    let record_digest = blake3_hash_postcard(record)?;
    let mut h = Blake3Hasher::new();
    h.update(JOURNAL_ENTRY_DOMAIN)
        .update_len_prefixed(id.as_bytes())
        .update(record_digest.as_bytes());
    Ok(h.finalize())
}

/// Incremental 1024-lane `u16` wrapping-addition BLAKE3-XOF homomorphic accumulator.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct LtHash16 {
    lanes: Option<Box<[u16; LTHASH_LANES]>>,
    count: u64,
}

impl LtHash16 {
    #[inline]
    fn apply_lanes(&mut self, entry_digest: &Blake3Hash, is_add: bool) {
        let mut buf = [0u8; LTHASH_BYTES];
        let mut h = Blake3Hasher::new_derive_key(JOURNAL_XOF_CONTEXT);
        h.update(entry_digest.as_bytes());
        h.finalize_xof_into(&mut buf);
        let (chunks, _) = buf.as_chunks::<2>();
        if is_add {
            let lanes = self
                .lanes
                .get_or_insert_with(|| Box::new([0u16; LTHASH_LANES]));
            for (l, &p) in lanes.iter_mut().zip(chunks) {
                *l = l.wrapping_add(u16::from_le_bytes(p));
            }
            self.count += 1;
        } else {
            if let Some(lanes) = self.lanes.as_mut() {
                for (l, &p) in lanes.iter_mut().zip(chunks) {
                    *l = l.wrapping_sub(u16::from_le_bytes(p));
                }
            }
            self.count = self.count.saturating_sub(1);
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn add(&mut self, entry_digest: &Blake3Hash) {
        self.apply_lanes(entry_digest, true);
    }

    #[inline]
    fn sub(&mut self, entry_digest: &Blake3Hash) {
        self.apply_lanes(entry_digest, false);
    }

    #[doc(hidden)]
    #[inline]
    pub fn state_hash(&self) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(JOURNAL_STATE_DOMAIN)
            .update(&self.count.to_le_bytes());
        if let Some(lanes) = &self.lanes {
            let mut buf = [0u8; LTHASH_BYTES];
            let (chunks, _) = buf.as_chunks_mut::<2>();
            for (slot, &lane) in chunks.iter_mut().zip(lanes.iter()) {
                *slot = lane.to_le_bytes();
            }
            h.update(&buf);
        } else {
            h.update(&[0u8; LTHASH_BYTES]);
        }
        h.finalize()
    }
}

fn check_ledger_state(
    acc: &LtHash16,
    ledger: &IntegrityLedger,
    extra_non_empty: bool,
    force_mismatch: bool,
) -> Result<(), IntegrityError> {
    match ledger.head_entry() {
        None if acc.count > 0 || extra_non_empty => Err(IntegrityError::Serialization(
            "non-empty journal has empty integrity ledger".to_string(),
        )),
        None => Ok(()),
        Some(head) => {
            let actual = acc.state_hash();
            if force_mismatch || actual != head.payload_hash {
                return Err(IntegrityError::DigestMismatch {
                    label: "journal entries".to_string(),
                    expected: head.payload_hash,
                    actual: if actual == head.payload_hash {
                        Blake3Hash::ZERO
                    } else {
                        actual
                    },
                });
            }
            Ok(())
        }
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
        duplicate |= !seen.insert(id);
        acc.add(&hash_journal_entry(id, record)?);
    }
    check_ledger_state(&acc, ledger, false, duplicate)
}

/// Target parent group for an upsert journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParentTarget {
    Unchanged,
    Root,
    Group(String),
}

impl ParentTarget {
    #[inline]
    pub fn as_option(&self) -> Option<Option<&str>> {
        match self {
            Self::Unchanged => None,
            Self::Root => Some(None),
            Self::Group(id) => Some(Some(id.as_str())),
        }
    }
}

/// A single key mutation in a journal upsert record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ChangeValue {
    Delete,
    Set(ConfigValue),
}

/// One change that has not reached the file yet, keyed by entry id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JournalRecord {
    Remove,
    Upsert {
        created: bool,
        parent: ParentTarget,
        position: Option<usize>,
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
    #[inline]
    pub fn iter(&self) -> JournalEntriesIter<'a> {
        JournalEntriesIter {
            slots: &self.journal.slots,
            front: self.journal.head,
            back: self.journal.tail,
            remaining: self.journal.len,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.journal.len
    }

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
        let slot = self.slots.get(self.front?)?;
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
        let slot = self.slots.get(self.back?)?;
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
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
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
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("Journal", 2)?;
        s.serialize_field("entries", &SerializeJournalEntries(self.entries()))?;
        s.serialize_field("ledger", self.ledger())?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for Journal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = JournalWire::deserialize(deserializer)?;
        Self::verify_and_build_journal(wire.entries, wire.ledger).map_err(|e| {
            serde::de::Error::custom(format!("journal integrity ledger verification failed: {e}"))
        })
    }
}

fn rehash_slot(acc: &mut LtHash16, slot: &mut JournalSlot) {
    slot.dirty = false;
    if let Some(old) = slot.committed_digest.take() {
        acc.sub(&old);
    }
    if let Some((id, record)) = slot.entry.as_ref() {
        let digest =
            hash_journal_entry(id, record).expect("journal entry postcard serialization failed");
        acc.add(&digest);
        slot.committed_digest = Some(digest);
    }
}

fn merge_upsert_changes(
    older: &mut Vec<(String, ChangeValue)>,
    newer: Vec<(String, ChangeValue)>,
    field_index: Option<&mut Option<HashMap<String, usize>>>,
) {
    if older.is_empty() {
        *older = newer;
        if let Some(fi) = field_index {
            *fi = None;
        }
        return;
    }
    let has_index = field_index.as_ref().is_some_and(|fi| fi.is_some());
    if !has_index && older.len() <= 8 && newer.len() <= 8 {
        for (k, v) in newer {
            if let Some((_, existing)) = older.iter_mut().find(|(ek, _)| ek == &k) {
                *existing = v;
            } else {
                older.push((k, v));
            }
        }
        return;
    }
    let build_index = |older: &[(String, ChangeValue)], extra: usize| {
        let mut map = HashMap::with_capacity(older.len() + extra);
        for (pos, (k, _)) in older.iter().enumerate() {
            map.entry(k.clone()).or_insert(pos);
        }
        map
    };
    let mut local_index;
    let idx_map = match field_index {
        Some(fi) => fi.get_or_insert_with(|| build_index(older, newer.len())),
        None => {
            local_index = build_index(older, newer.len());
            &mut local_index
        }
    };
    for (k, v) in newer {
        if let Some(&pos) = idx_map.get(&k) {
            older[pos].1 = v;
        } else {
            let pos = older.len();
            idx_map.insert(k.clone(), pos);
            older.push((k, v));
        }
    }
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    fn build_from_entries(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<(Self, bool), IntegrityError> {
        let mut slots = Vec::with_capacity(entries.len());
        let mut index = HashMap::with_capacity(entries.len());
        let (mut head, mut tail, mut len, mut duplicate) = (None, None, 0usize, false);
        let mut acc = LtHash16::default();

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
            if let Some(p) = prev {
                slots[p].next = Some(idx);
            } else {
                head = Some(idx);
            }
            tail = Some(idx);
            duplicate |= index.insert(id, idx).is_some();
            len += 1;
        }

        Ok((
            Self {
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
            },
            duplicate,
        ))
    }

    fn verify_and_build_journal(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<Self, IntegrityError> {
        ledger.verify()?;
        let (journal, duplicate) = Self::build_from_entries(entries, ledger)?;
        check_ledger_state(&journal.acc, &journal.ledger, false, duplicate)?;
        Ok(journal)
    }

    #[doc(hidden)]
    pub fn from_parts(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<Self, IntegrityError> {
        Ok(Self::build_from_entries(entries, ledger)?.0)
    }

    #[doc(hidden)]
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[doc(hidden)]
    #[inline]
    pub fn field_index_len(&self, id: &str) -> Option<usize> {
        self.slots[*self.index.get(id)?]
            .field_index
            .as_ref()
            .map(HashMap::len)
    }

    #[doc(hidden)]
    #[inline]
    pub fn raw_ledger_len(&self) -> usize {
        self.ledger.len()
    }

    #[doc(hidden)]
    pub fn tamper_entry_unhashed(&mut self, id: &str, record: JournalRecord) {
        if let Some(&idx) = self.index.get(id) {
            self.slots[idx].entry = Some((id.to_owned(), record));
        }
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

    fn unlink_slot(
        &mut self,
        idx: usize,
        clear_dirty: bool,
    ) -> (Option<String>, Option<Blake3Hash>) {
        let slot = &mut self.slots[idx];
        let removed_id = slot.entry.take().map(|(id, _)| id);
        slot.field_index = None;
        if clear_dirty {
            slot.dirty = false;
        }
        let (prev, next, digest) = (slot.prev, slot.next, slot.committed_digest.take());
        match prev {
            Some(p) => self.slots[p].next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.slots[n].prev = prev,
            None => self.tail = prev,
        }
        self.slots[idx].prev = None;
        self.slots[idx].next = self.free_head;
        self.free_head = Some(idx);
        self.len -= 1;
        (removed_id, digest)
    }

    fn adopt_committed_cache(&mut self) {
        if let Some(snap) = self.committed_cache.take() {
            self.acc = snap.acc;
            self.ledger = snap.ledger;
            for (idx, digest) in snap.slot_digests {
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
            for old in &self.pending_removals {
                acc.sub(old);
            }
            let mut slot_digests = Vec::with_capacity(self.dirty_slots.len());
            for &idx in &self.dirty_slots {
                let slot = &self.slots[idx];
                if let Some(old) = slot.committed_digest.as_ref() {
                    acc.sub(old);
                }
                let new_digest = slot.entry.as_ref().map(|(id, rec)| {
                    let d = hash_journal_entry(id, rec)
                        .expect("journal entry postcard serialization failed");
                    acc.add(&d);
                    d
                });
                slot_digests.push((idx, new_digest));
            }
            let mut ledger = self.ledger.clone();
            ledger.append(self.pending_kind.unwrap_or("journal.set"), acc.state_hash());
            CommittedSnapshot {
                acc,
                ledger,
                slot_digests,
            }
        }))
    }

    fn append_ledger_state(&mut self, kind: &'static str) {
        let h = self.acc.state_hash();
        self.ledger.append(kind, h);
    }

    /// Flush any pending dirty slot mutations into the incremental `LtHash16` accumulator
    /// and append a single coalesced BLAKE3 hash-chained entry to the integrity ledger.
    pub fn flush(&mut self) {
        self.adopt_committed_cache();
        if !self.is_dirty() {
            return;
        }
        for old in self.pending_removals.drain(..) {
            self.acc.sub(&old);
        }
        for idx in self.dirty_slots.drain(..) {
            rehash_slot(&mut self.acc, &mut self.slots[idx]);
        }
        let kind = self.pending_kind.take().unwrap_or("journal.set");
        self.append_ledger_state(kind);
    }

    #[inline]
    pub fn ledger(&self) -> &IntegrityLedger {
        self.materialize_committed()
            .map_or(&self.ledger, |s| &s.ledger)
    }

    #[inline]
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger().head()
    }

    #[inline]
    pub fn entries(&self) -> JournalEntries<'_> {
        JournalEntries { journal: self }
    }

    #[inline]
    pub fn into_entries(mut self) -> Vec<(String, JournalRecord)> {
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
        out
    }

    /// Verify the journal's incremental `LtHash16` accumulator against the integrity ledger head in O(1).
    pub fn verify_head(&self) -> Result<(), IntegrityError> {
        let (acc, ledger) = match self.materialize_committed() {
            Some(s) => (&s.acc, &s.ledger),
            None => (&self.acc, &self.ledger),
        };
        check_ledger_state(acc, ledger, self.len > 0, acc.count != self.len as u64)
    }

    /// Verify the journal's BLAKE3 hash-chain ledger and canonical entries state digest in O(n).
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        verify_journal_entries(
            self.entries().iter().map(|(k, v)| (k.as_str(), v)),
            self.ledger(),
        )
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|e| IntegrityError::Serialization(e.to_string()))
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (wire, trailing): (JournalWire, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|e| IntegrityError::Serialization(e.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(
                "unexpected trailing bytes after journal".to_string(),
            ));
        }
        Self::verify_and_build_journal(wire.entries, wire.ledger)
    }

    #[inline]
    pub fn get(&self, id: &str) -> Option<&JournalRecord> {
        self.slots
            .get(*self.index.get(id)?)?
            .entry
            .as_ref()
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
            let new_slot = |dirty| JournalSlot {
                entry: Some((id.clone(), record)),
                committed_digest: None,
                dirty,
                field_index: None,
                prev,
                next: None,
            };
            let slot_idx = if let Some(free_idx) = self.free_head {
                self.free_head = self.slots[free_idx].next;
                let was_dirty = self.slots[free_idx].dirty;
                self.slots[free_idx] = new_slot(was_dirty);
                free_idx
            } else {
                let idx = self.slots.len();
                self.slots.push(new_slot(false));
                idx
            };
            if let Some(p) = prev {
                self.slots[p].next = Some(slot_idx);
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

    /// Merge `record` into the existing slot for `id` in place (or insert/delete as needed).
    pub fn merge(&mut self, id: &str, record: JournalRecord) {
        self.adopt_committed_cache();
        let Some(&slot_idx) = self.index.get(id) else {
            self.set(id.to_string(), record);
            return;
        };
        let slot = &mut self.slots[slot_idx];
        let Some((_, existing)) = slot.entry.as_mut() else {
            self.set(id.to_string(), record);
            return;
        };
        let should_delete = match (existing, record) {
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
                    parent: op,
                    position: opos,
                    changes: oc,
                    ..
                },
                JournalRecord::Upsert {
                    parent: np,
                    position: npos,
                    changes: nc,
                    ..
                },
            ) => {
                let relocated = np != ParentTarget::Unchanged;
                if relocated {
                    *op = np;
                }
                if relocated || npos.is_some() {
                    *opos = npos;
                }
                merge_upsert_changes(oc, nc, Some(&mut slot.field_index));
                false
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
        if let (_, Some(digest)) = self.unlink_slot(slot_idx, false) {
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

pub fn flatten_ref_into<'a>(
    data: &'a [ConfigValue],
    parent: Option<&'a str>,
    result: &mut HashMap<&'a str, FlatEntryRef<'a>>,
) {
    for (position, options) in data.iter().enumerate() {
        let (id, children) = (options.spec_id(), options.group_members());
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
    for (id, entry) in flatten_ref(data) {
        result.insert(
            id.to_owned(),
            FlatEntry {
                parent: entry.parent.or(parent).map(str::to_owned),
                position: entry.position,
                options: entry.options.clone(),
            },
        );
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
            return Some((list.remove(idx), parent.map(str::to_string), idx));
        }
        let child_parent = list[idx].spec_id().map(str::to_string);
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
            return Some((item, parent.map(str::to_string)));
        }
        let child_parent = item.spec_id().map(str::to_string);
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
    find_entry_mut(list, group_id, None)?.0.group_members_mut()
}

/// Insert `options` under `parent` at `position`, clamped to the length of the list.
pub fn place(
    data: &mut Vec<ConfigValue>,
    options: ConfigValue,
    parent: Option<&str>,
    position: Option<usize>,
) -> bool {
    let target = match parent {
        None => data,
        Some(gid) => match find_group_members_mut(data, gid) {
            Some(list) => list,
            None => return false,
        },
    };
    let pos = position.map_or(target.len(), |p| p.min(target.len()));
    target.insert(pos, options);
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeLoc {
    parent: Option<String>,
    pos: usize,
}

/// Single-pass index mapping each `spec_id` to its parent group id and child position.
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
        let (mut current, max_depth) = (id, self.nodes.len());
        for _ in 0..max_depth {
            let loc = self.nodes.get(current)?;
            match loc.parent.as_deref() {
                Some(p) => current = p,
                None => return Some((current.to_owned(), loc.pos)),
            }
        }
        None
    }

    #[inline]
    pub fn root_pos(&self, root_id: &str, entries_len: usize) -> Option<usize> {
        let loc = self.nodes.get(root_id)?;
        (loc.parent.is_none() && loc.pos < entries_len).then_some(loc.pos)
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
        if self
            .nodes
            .get(id)
            .is_some_and(|loc| loc.parent.as_deref() == parent)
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
        let mut rev = Vec::with_capacity(4);
        let (mut current, max_depth) = (id, self.nodes.len());
        while let Some(loc) = self.nodes.get(current) {
            rev.push(loc.pos);
            if rev.len() > max_depth {
                return None;
            }
            match loc.parent.as_deref() {
                Some(p) => current = p,
                None => {
                    rev.reverse();
                    return Some(rev);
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
            if let Some(item) = data.get(loc.pos).filter(|v| v.spec_id() == Some(id)) {
                return Some(item);
            }
            return self
                .has_unindexed_groups
                .then(|| find_entry_ref(data, id))
                .flatten();
        }
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get(idx)?.group_members()?;
            }
            if let Some(item) = list.get(*path.last()?).filter(|v| v.spec_id() == Some(id)) {
                return Some(item);
            }
        }
        self.has_unindexed_groups
            .then(|| find_entry_ref(data, id))
            .flatten()
    }

    pub fn get_entry_mut<'a>(
        &self,
        data: &'a mut [ConfigValue],
        id: &str,
    ) -> Option<&'a mut ConfigValue> {
        if let Some(loc) = self.nodes.get(id)
            && loc.parent.is_none()
        {
            return data.get_mut(loc.pos).filter(|v| v.spec_id() == Some(id));
        }
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get_mut(idx)?.group_members_mut()?.as_mut_slice();
            }
            return list
                .get_mut(*path.last()?)
                .filter(|v| v.spec_id() == Some(id));
        }
        self.has_unindexed_groups
            .then(|| find_entry_mut(data, id, None).map(|(e, _)| e))
            .flatten()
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
            if let Some(sid) = sib.spec_id()
                && let Some(loc) = self.nodes.get_mut(sid)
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
        let target = match parent {
            None => data,
            Some(gid) => match self.get_group_members_mut(data, gid) {
                Some(list) => list,
                None => return,
            },
        };
        let mut is_dead = vec![false; target.len()];
        let mut any_dead = false;
        for idx in dead_indices {
            if let Some(slot) = is_dead.get_mut(idx) {
                *slot = true;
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
                target.swap(write, read);
            }
            if let Some(sid) = target[write].spec_id()
                && let Some(loc) = self.nodes.get_mut(sid)
                && loc.parent.as_deref() == parent
            {
                loc.pos = write;
            }
            write += 1;
        }
        target.truncate(write);
    }

    pub(crate) fn compact_parent(&mut self, data: &mut Vec<ConfigValue>, parent: Option<&str>) {
        if !self.tombstones.is_empty()
            && let Some(dead) = self.tombstones.remove(&parent.map(str::to_string))
        {
            self.compact_list(data, parent, dead);
        }
    }

    #[doc(hidden)]
    pub fn compact(&mut self, data: &mut Vec<ConfigValue>) {
        if self.tombstones.is_empty() {
            return;
        }
        for (parent, dead) in std::mem::take(&mut self.tombstones) {
            self.compact_list(data, parent.as_deref(), dead);
        }
    }

    fn detach_impl(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
        deferred: bool,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        if !deferred && self.has_tombstones() {
            self.compact(data);
        }
        if let Some(path) = self.path_to(id) {
            let parent = self.nodes.get(id)?.parent.clone();
            let pos = *path.last()?;
            let target = Self::navigate_list_mut(data, &path[..path.len() - 1])?;
            if target.get(pos).and_then(|v| v.spec_id()) == Some(id) {
                let removed = if deferred {
                    let r = std::mem::replace(&mut target[pos], ConfigValue::Null);
                    self.tombstones.entry(parent.clone()).or_default().push(pos);
                    r
                } else {
                    let r = target.remove(pos);
                    self.update_sibling_positions(&target[pos..], parent.as_deref(), pos);
                    r
                };
                self.unindex_subtree(&removed, parent.as_deref());
                return Some((removed, parent, pos));
            }
        }
        if self.has_unindexed_groups {
            if deferred {
                self.compact(data);
            }
            return detach_in_list(data, id, None);
        }
        None
    }

    #[doc(hidden)]
    pub fn detach_deferred(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        self.detach_impl(data, id, true)
    }

    pub fn detach(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        self.detach_impl(data, id, false)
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
        let target = match parent {
            None => data,
            Some(gid) => match self.get_group_members_mut(data, gid) {
                Some(list) => list,
                None => return Err(options),
            },
        };
        let pos = position.map_or(target.len(), |p| p.min(target.len()));
        target.insert(pos, options);
        if pos + 1 < target.len() {
            self.update_sibling_positions(&target[pos + 1..], parent, pos + 1);
        }
        self.index_subtree(&target[pos], parent, pos);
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
    if let Some(entries) = legacy.as_object_ref() {
        for (k, old_v) in entries {
            if k == "id" {
                continue;
            }
            match options.get(k) {
                Some(new_v) if deep_equal(old_v, new_v) => {}
                Some(new_v) => changes.push((k.clone(), ChangeValue::Set(new_v.clone()))),
                None => changes.push((k.clone(), ChangeValue::Delete)),
            }
        }
    }
    if let Some(entries) = options.as_object_ref() {
        for (k, new_v) in entries {
            if k != "id" && !legacy.has_field(k) {
                changes.push((k.clone(), ChangeValue::Set(new_v.clone())));
            }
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
                created,
                parent: op,
                position: opos,
                changes: mut oc,
            },
            JournalRecord::Upsert {
                parent: np,
                position: npos,
                changes: nc,
                ..
            },
        ) => {
            let relocated = np != ParentTarget::Unchanged;
            merge_upsert_changes(&mut oc, nc, None);
            Some(JournalRecord::Upsert {
                created,
                parent: if relocated { np } else { op },
                position: if relocated || npos.is_some() {
                    npos
                } else {
                    opos
                },
                changes: oc,
            })
        }
    }
}

/// Merge a record into `journal` for `id` in place.
pub fn merge_journal(journal: &mut Journal, id: &str, record: JournalRecord) {
    journal.merge(id, record);
}

/// Apply key changes to `options`, respecting an optional key filter.
pub fn apply_changes<F: FnMut(&str) -> bool>(
    options: &mut ConfigValue,
    changes: &[(String, ChangeValue)],
    mut filter: F,
) {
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
pub fn apply_journal<F: FnMut(&str, Option<&str>) -> bool>(
    data: &mut Vec<ConfigValue>,
    journal: &Journal,
    mut filter: F,
) -> Vec<DiagnosticWarning> {
    let mut warnings = Vec::new();
    let mut idx = TreeIndex::build(data);

    for (id, record) in journal.entries() {
        if !filter(id, None) {
            continue;
        }
        match record {
            JournalRecord::Remove => {
                idx.detach_deferred(data, id);
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                let may_change_members = changes.iter().any(|(k, _)| k == "config" || k == "name");
                let cur_parent = idx.parent_of(id).map(|p| p.map(str::to_string));
                let entry_opt = if cur_parent.is_some() {
                    if may_change_members && idx.has_tombstones_in(Some(id)) {
                        idx.compact_parent(data, Some(id));
                    }
                    idx.get_entry_mut(data, id)
                        .map(|e| (e, cur_parent.flatten()))
                } else if idx.has_unindexed_groups() {
                    idx.compact(data);
                    find_entry_mut(data, id, None)
                } else {
                    None
                };

                if let Some((entry, current_parent)) = entry_opt {
                    if may_change_members && let Some(old) = entry.group_members() {
                        idx.unindex_list(old, Some(id));
                    }
                    apply_changes(entry, changes, |k| filter(id, Some(k)));
                    if may_change_members && let Some(new) = entry.group_members() {
                        idx.index_list(new, Some(id));
                    }
                    let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
                    let parent_changed = current_parent.as_deref() != target_parent;
                    if (parent_changed || position.is_some()) && idx.has_tombstones() {
                        idx.compact(data);
                    }
                    let pos_changed =
                        matches!((*position, idx.position_of(id)), (Some(p), Some(c)) if p != c);
                    if (parent_changed || pos_changed)
                        && let Some((detached, old_p, old_pos)) = idx.detach(data, id)
                        && let Err(detached) = idx.place(data, detached, target_parent, *position)
                    {
                        warnings.push(DiagnosticWarning::new(
                            "cannot transfer entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        let _ = idx.place(data, detached, old_p.as_deref(), Some(old_pos));
                    }
                } else {
                    let mut opts = ConfigValue::object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut opts, changes, |k| filter(id, Some(k)));
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if idx.place(data, opts, target_parent, *position).is_err() {
                        warnings.push(DiagnosticWarning::new(
                            "cannot place entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                    }
                }
            }
        }
    }
    idx.compact(data);
    warnings
}

/// Overlay `journal` onto `data` in place, verifying the ledger head and recording `"journal.apply"`.
pub fn apply_journal_with_ledger<F: FnMut(&str, Option<&str>) -> bool>(
    data: &mut Vec<ConfigValue>,
    journal: &mut Journal,
    filter: F,
) -> Result<Vec<DiagnosticWarning>, IntegrityError> {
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
        self.get(id).map(|e| FlatEntryRef {
            parent: e.parent.as_deref(),
            position: e.position,
            options: &e.options,
        })
    }
}

impl<'a> FlatMap for HashMap<&'a str, FlatEntryRef<'a>> {
    #[inline]
    fn get_ref(&self, id: &str) -> Option<FlatEntryRef<'_>> {
        self.get(id).copied()
    }
}

/// Three-way reconciliation of a journal against a new file state.
pub fn reconcile<F: FnMut(&str, Option<&str>) -> bool>(
    journal: &mut Journal,
    base: &HashMap<String, FlatEntry>,
    theirs: &HashMap<String, FlatEntry>,
    file_owned: F,
) -> Vec<Conflict> {
    reconcile_impl(
        journal,
        base,
        theirs,
        std::ptr::eq(base, theirs),
        file_owned,
    )
}

/// Borrowed three-way reconciliation of a journal against a new file state.
pub fn reconcile_ref<'a, F: FnMut(&str, Option<&str>) -> bool>(
    journal: &mut Journal,
    base: &HashMap<&'a str, FlatEntryRef<'a>>,
    theirs: &HashMap<&'a str, FlatEntryRef<'a>>,
    file_owned: F,
) -> Vec<Conflict> {
    reconcile_impl(
        journal,
        base,
        theirs,
        std::ptr::eq(base, theirs),
        file_owned,
    )
}

#[doc(hidden)]
pub fn reconcile_same_base_ref<'a, F: FnMut(&str, Option<&str>) -> bool>(
    journal: &mut Journal,
    base: &HashMap<&'a str, FlatEntryRef<'a>>,
    file_owned: F,
) -> Vec<Conflict> {
    reconcile_impl(journal, base, base, true, file_owned)
}

fn reconcile_impl<M: FlatMap, F: FnMut(&str, Option<&str>) -> bool>(
    journal: &mut Journal,
    base: &M,
    theirs: &M,
    same_base: bool,
    mut file_owned: F,
) -> Vec<Conflict> {
    let mut conflicts = Vec::new();
    journal.adopt_committed_cache();
    for old in journal.pending_removals.drain(..) {
        journal.acc.sub(&old);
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
                Some(false)
            } else {
                let (b, t) = if same_base {
                    let e = base.get_ref(id);
                    (e, e)
                } else {
                    (base.get_ref(id), theirs.get_ref(id))
                };
                match record {
                    JournalRecord::Remove => match t {
                        None => None,
                        Some(te)
                            if !same_base
                                && b.is_none_or(|be| !deep_equal(te.options, be.options)) =>
                        {
                            conflicts.push(Conflict {
                                id: id.clone(),
                                reason: if b.is_some() {
                                    "modified in file, removed at runtime"
                                } else {
                                    "added in file, removed at runtime"
                                }
                                .to_string(),
                            });
                            None
                        }
                        Some(_) => Some(false),
                    },
                    JournalRecord::Upsert {
                        created,
                        parent,
                        position,
                        changes,
                    } => {
                        if let Some(te) = t {
                            let mut changed = std::mem::replace(created, false);
                            if !same_base {
                                let prev_len = changes.len();
                                changes.retain(|(key, cv)| {
                                    if !file_owned(id, Some(key)) {
                                        return true;
                                    }
                                    let bv = b.and_then(|e| e.options.get(key));
                                    let tv = te.options.get(key);
                                    let bv_eq_tv = match (bv, tv) {
                                        (None, None) => true,
                                        (Some(x), Some(y)) => deep_equal(x, y),
                                        _ => false,
                                    };
                                    let tv_eq_ours = match (tv, cv) {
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
                                changed |= changes.len() != prev_len;
                                if let Some(tp) = parent.as_option()
                                    && let Some(be) = b
                                    && te.parent != be.parent
                                    && te.parent != tp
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
                            let transferred = parent.as_option().is_some_and(|tp| tp != te.parent);
                            if !same_base
                                && !transferred
                                && let Some(tp) = *position
                                && let Some(be) = b
                                && (te.parent != be.parent || te.position != be.position)
                                && te.position != tp
                            {
                                conflicts.push(Conflict {
                                    id: id.clone(),
                                    reason: "reordered both in file and at runtime".to_string(),
                                });
                                *position = None;
                                changed = true;
                            }
                            let reordered = position.is_some_and(|tp| tp != te.position);
                            (!changes.is_empty() || transferred || reordered).then_some(changed)
                        } else if b.is_some() {
                            conflicts.push(Conflict {
                                id: id.clone(),
                                reason: "removed in file, modified at runtime".to_string(),
                            });
                            None
                        } else {
                            Some(false)
                        }
                    }
                }
            }
        };

        match outcome {
            Some(changed) => {
                let slot = &mut journal.slots[idx];
                if changed || slot.dirty {
                    if changed {
                        slot.field_index = None;
                    }
                    rehash_slot(&mut journal.acc, slot);
                }
            }
            None => {
                let (removed_id, old_digest) = journal.unlink_slot(idx, true);
                if let Some(id) = removed_id {
                    journal.index.remove(&id);
                }
                if let Some(d) = old_digest {
                    journal.acc.sub(&d);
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
