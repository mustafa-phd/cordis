use std::collections::HashSet;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, blake3_hash_postcard,
};

use super::store::JournalRecord;

const LTHASH_LANES: usize = 1024;
const LTHASH_BYTES: usize = LTHASH_LANES * 2;
const JOURNAL_ENTRY_DOMAIN: &[u8] = b"cordis:config:journal:entry:v2\0";
const JOURNAL_STATE_DOMAIN: &[u8] = b"cordis:config:journal:state:v2\0";
const JOURNAL_XOF_CONTEXT: &str = "cordis:config:journal:lthash16:v2";

pub(super) fn hash_journal_entry(
    id: &str,
    record: &JournalRecord,
) -> Result<Blake3Hash, IntegrityError> {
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
#[derive(Debug, Clone, Default)]
pub(super) struct LtHash16 {
    lanes: Option<Box<[u16; LTHASH_LANES]>>,
    pub(super) count: u64,
}

impl LtHash16 {
    pub(super) fn add(&mut self, entry_digest: &Blake3Hash) {
        let mut buf = [0u8; LTHASH_BYTES];
        expand_entry_lanes(entry_digest, &mut buf);
        let lanes = self
            .lanes
            .get_or_insert_with(|| Box::new([0u16; LTHASH_LANES]));
        for (i, lane) in lanes.iter_mut().enumerate() {
            let v = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
            *lane = lane.wrapping_add(v);
        }
        self.count += 1;
    }

    pub(super) fn sub(&mut self, entry_digest: &Blake3Hash) {
        let mut buf = [0u8; LTHASH_BYTES];
        expand_entry_lanes(entry_digest, &mut buf);
        if let Some(lanes) = self.lanes.as_mut() {
            for (i, lane) in lanes.iter_mut().enumerate() {
                let v = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
                *lane = lane.wrapping_sub(v);
            }
        }
        self.count = self.count.saturating_sub(1);
    }

    pub(super) fn state_hash(&self) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(JOURNAL_STATE_DOMAIN)
            .update(&self.count.to_le_bytes());
        if let Some(lanes) = &self.lanes {
            let mut buf = [0u8; LTHASH_BYTES];
            for (i, &lane) in lanes.iter().enumerate() {
                let bytes = lane.to_le_bytes();
                buf[i * 2] = bytes[0];
                buf[i * 2 + 1] = bytes[1];
            }
            hasher.update(&buf);
        } else {
            hasher.update(&[0u8; LTHASH_BYTES]);
        }
        hasher.finalize()
    }
}

pub(super) fn verify_journal_entries<'a>(
    entries: impl Iterator<Item = (&'a str, &'a JournalRecord)>,
    ledger: &IntegrityLedger,
) -> Result<(), IntegrityError> {
    ledger.verify()?;
    let mut acc = LtHash16::default();
    let mut seen = HashSet::new();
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
