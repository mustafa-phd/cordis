use std::collections::HashMap;

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

use super::integrity::{LtHash16, hash_journal_entry, verify_journal_entries};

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
pub(super) struct JournalSlot {
    entry: Option<(String, JournalRecord)>,
    digest: Blake3Hash,
    prev: Option<usize>,
    next: Option<usize>,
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
        let slot = &self.slots[idx];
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
        let slot = &self.slots[idx];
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
    pub(super) slots: Vec<JournalSlot>,
    head: Option<usize>,
    tail: Option<usize>,
    free_head: Option<usize>,
    len: usize,
    index: HashMap<String, usize>,
    acc: LtHash16,
    ledger: IntegrityLedger,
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
        state.serialize_field("ledger", &self.ledger)?;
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
                digest,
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
        })
    }

    #[cfg(test)]
    pub(super) fn from_parts(
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    ) -> Result<Self, IntegrityError> {
        let mut journal = Self {
            slots: Vec::with_capacity(entries.len()),
            head: None,
            tail: None,
            free_head: None,
            len: 0,
            index: HashMap::with_capacity(entries.len()),
            acc: LtHash16::default(),
            ledger,
        };
        journal.load_entries(entries)?;
        Ok(journal)
    }

    pub(super) fn load_entries(
        &mut self,
        entries: Vec<(String, JournalRecord)>,
    ) -> Result<(), IntegrityError> {
        self.slots.clear();
        self.head = None;
        self.tail = None;
        self.free_head = None;
        self.len = 0;
        self.index.clear();
        self.acc = LtHash16::default();
        self.slots.reserve(entries.len());
        self.index.reserve(entries.len());
        for (id, record) in entries {
            let digest = hash_journal_entry(&id, &record)?;
            let idx = self.slots.len();
            let prev = self.tail;
            self.slots.push(JournalSlot {
                entry: Some((id.clone(), record)),
                digest,
                prev,
                next: None,
            });
            if let Some(prev_idx) = prev {
                self.slots[prev_idx].next = Some(idx);
            } else {
                self.head = Some(idx);
            }
            self.tail = Some(idx);
            self.index.insert(id, idx);
            self.len += 1;
            self.acc.add(&digest);
        }
        Ok(())
    }

    pub(super) fn take_entries(&mut self) -> Vec<(String, JournalRecord)> {
        let mut out = Vec::with_capacity(self.len);
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let slot = &mut self.slots[idx];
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
        out
    }

    pub(super) fn append_ledger_state(&mut self, kind: &'static str) {
        let payload_hash = self.acc.state_hash();
        self.ledger.append(kind, payload_hash);
    }

    /// Borrow the verifiable BLAKE3 hash-chain ledger recording journal transitions.
    #[inline]
    pub fn ledger(&self) -> &IntegrityLedger {
        &self.ledger
    }

    /// Return the current BLAKE3 head digest of the journal's integrity ledger in O(1) time.
    #[inline]
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger.head()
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

    /// Verify the journal's BLAKE3 hash-chain ledger and canonical entries state digest in O(n) time.
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        verify_journal_entries(
            self.entries().iter().map(|(k, v)| (k.as_str(), v)),
            &self.ledger,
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

    pub fn get(&self, id: &str) -> Option<&JournalRecord> {
        let &slot_idx = self.index.get(id)?;
        self.slots
            .get(slot_idx)
            .and_then(|slot| slot.entry.as_ref())
            .map(|(_, v)| v)
    }

    pub fn set(&mut self, id: impl Into<String>, record: JournalRecord) {
        let id = id.into();
        let new_digest =
            hash_journal_entry(&id, &record).expect("journal entry postcard serialization failed");
        if let Some(&slot_idx) = self.index.get(&id) {
            let slot = &mut self.slots[slot_idx];
            self.acc.sub(&slot.digest);
            self.acc.add(&new_digest);
            slot.digest = new_digest;
            if let Some((_, existing)) = slot.entry.as_mut() {
                *existing = record;
            }
        } else {
            let prev = self.tail;
            let slot_idx = if let Some(free_idx) = self.free_head {
                self.free_head = self.slots[free_idx].next;
                self.slots[free_idx] = JournalSlot {
                    entry: Some((id.clone(), record)),
                    digest: new_digest,
                    prev,
                    next: None,
                };
                free_idx
            } else {
                let idx = self.slots.len();
                self.slots.push(JournalSlot {
                    entry: Some((id.clone(), record)),
                    digest: new_digest,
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
            self.acc.add(&new_digest);
        }
        self.append_ledger_state("journal.set");
    }

    pub fn delete(&mut self, id: &str) -> bool {
        let Some(slot_idx) = self.index.remove(id) else {
            return false;
        };
        let (prev, next, digest) = {
            let slot = &mut self.slots[slot_idx];
            slot.entry = None;
            (slot.prev, slot.next, slot.digest)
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
        self.slots[slot_idx].digest = Blake3Hash::ZERO;
        self.free_head = Some(slot_idx);
        self.len -= 1;
        self.acc.sub(&digest);
        self.append_ledger_state("journal.delete");
        true
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }
}
