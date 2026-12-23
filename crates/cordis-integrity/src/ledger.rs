//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints and
//! postcard-framed on-disk durability.

use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;

use cordis_core::codec::{decode_postcard_with_seed, encode_postcard};
use serde::{Deserialize, Serialize, de::DeserializeSeed};

use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash_postcard, ser_err};

pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";

fn peek_postcard_seq_len(bytes: &[u8]) -> Option<usize> {
    let mut out = 0usize;
    let mut shift = 0u32;
    for &b in bytes.iter().take(10) {
        let part = usize::from(b & 0x7f);
        let shifted = part.checked_shl(shift)?;
        if (shifted >> shift) != part {
            return None;
        }
        out |= shifted;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: Blake3Hash,
    pub payload_hash: Blake3Hash,
    pub kind: String,
    pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
    pub(crate) fn compute_entry_hash(
        seq: u64,
        prev: &Blake3Hash,
        payload: &Blake3Hash,
        kind: &str,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_DOMAIN)
            .update(&seq.to_le_bytes())
            .update(prev.as_bytes())
            .update(payload.as_bytes())
            .update_len_prefixed(kind.as_bytes());
        h.finalize()
    }

    #[must_use]
    pub fn verify_hash(&self) -> bool {
        Self::compute_entry_hash(self.seq, &self.prev_hash, &self.payload_hash, &self.kind)
            == self.entry_hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerDecodeLimits {
    pub max_bytes: usize,
    pub max_entries: usize,
    pub max_kind_bytes: usize,
}

impl LedgerDecodeLimits {
    pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_MAX_ENTRIES: usize = DEFAULT_LEDGER_MAX_ENTRIES;
    pub const DEFAULT_MAX_KIND_BYTES: usize = 1024;
}

impl Default for LedgerDecodeLimits {
    fn default() -> Self {
        Self {
            max_bytes: Self::DEFAULT_MAX_BYTES,
            max_entries: Self::DEFAULT_MAX_ENTRIES,
            max_kind_bytes: Self::DEFAULT_MAX_KIND_BYTES,
        }
    }
}

struct BoundedStringSeed<'a> {
    max_bytes: usize,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed<'_> {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        struct V<'a> {
            max_bytes: usize,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded UTF-8 string")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
                if v.len() > self.max_bytes {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entry kind bytes",
                        limit: self.max_bytes,
                        actual: v.len(),
                    });
                    return Err(E::custom("kind length exceeds limit"));
                }
                Ok(v.to_owned())
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
                if v.len() > self.max_bytes {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entry kind bytes",
                        limit: self.max_bytes,
                        actual: v.len(),
                    });
                    return Err(E::custom("kind length exceeds limit"));
                }
                Ok(v)
            }
        }
        d.deserialize_str(V {
            max_bytes: self.max_bytes,
            limit_err: self.limit_err,
        })
    }
}

struct BoundedEntrySeed<'a> {
    max_kind_bytes: usize,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> DeserializeSeed<'de> for BoundedEntrySeed<'_> {
    type Value = LedgerEntry;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<LedgerEntry, D::Error> {
        struct V<'a> {
            max_kind_bytes: usize,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = LedgerEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a LedgerEntry")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<LedgerEntry, A::Error> {
                let seq_num: u64 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let prev_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                let payload_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                let kind = seq
                    .next_element_seed(BoundedStringSeed {
                        max_bytes: self.max_kind_bytes,
                        limit_err: self.limit_err,
                    })?
                    .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
                let entry_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
                Ok(LedgerEntry {
                    seq: seq_num,
                    prev_hash,
                    payload_hash,
                    kind,
                    entry_hash,
                })
            }
        }
        d.deserialize_tuple(
            5,
            V {
                max_kind_bytes: self.max_kind_bytes,
                limit_err: self.limit_err,
            },
        )
    }
}

struct BoundedLedgerSeed<'a> {
    limits: LedgerDecodeLimits,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> DeserializeSeed<'de> for BoundedLedgerSeed<'_> {
    type Value = IntegrityLedger;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<IntegrityLedger, D::Error> {
        struct V<'a> {
            limits: LedgerDecodeLimits,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = IntegrityLedger;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of LedgerEntry items")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<IntegrityLedger, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > self.limits.max_entries
                {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entries",
                        limit: self.limits.max_entries,
                        actual: hint,
                    });
                    return Err(serde::de::Error::custom("entry count exceeds limit"));
                }
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(self.limits.max_entries)
                    .min(1024);
                let mut entries = VecDeque::with_capacity(cap);
                while let Some(entry) = seq.next_element_seed(BoundedEntrySeed {
                    max_kind_bytes: self.limits.max_kind_bytes,
                    limit_err: self.limit_err,
                })? {
                    if entries.len() >= self.limits.max_entries {
                        *self.limit_err = Some(IntegrityError::LimitExceeded {
                            kind: "ledger entries",
                            limit: self.limits.max_entries,
                            actual: entries.len().saturating_add(1),
                        });
                        return Err(serde::de::Error::custom("entry count exceeds limit"));
                    }
                    entries.push_back(entry);
                }
                Ok(IntegrityLedger {
                    entries,
                    max_entries: self.limits.max_entries.max(1),
                    evicted_count: 0,
                    anchor_prev_hash: Blake3Hash::ZERO,
                    contiguous_cache: OnceLock::new(),
                })
            }
        }
        d.deserialize_seq(V {
            limits: self.limits,
            limit_err: self.limit_err,
        })
    }
}

pub struct IntegrityLedger {
    entries: VecDeque<LedgerEntry>,
    max_entries: usize,
    evicted_count: u64,
    anchor_prev_hash: Blake3Hash,
    contiguous_cache: OnceLock<Vec<LedgerEntry>>,
}

impl Default for IntegrityLedger {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_LEDGER_MAX_ENTRIES)
    }
}

impl Clone for IntegrityLedger {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            max_entries: self.max_entries,
            evicted_count: self.evicted_count,
            anchor_prev_hash: self.anchor_prev_hash,
            contiguous_cache: OnceLock::new(),
        }
    }
}

impl PartialEq for IntegrityLedger {
    fn eq(&self, other: &Self) -> bool {
        self.evicted_count == other.evicted_count
            && self.anchor_prev_hash == other.anchor_prev_hash
            && self.entries == other.entries
    }
}

impl Eq for IntegrityLedger {}

impl fmt::Debug for IntegrityLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegrityLedger")
            .field("entries", &self.entries)
            .field("max_entries", &self.max_entries)
            .field("evicted_count", &self.evicted_count)
            .finish()
    }
}

impl Serialize for IntegrityLedger {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.entries.len()))?;
        for entry in &self.entries {
            seq.serialize_element(entry)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for IntegrityLedger {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut limit_err = None;
        BoundedLedgerSeed {
            limits: LedgerDecodeLimits::default(),
            limit_err: &mut limit_err,
        }
        .deserialize(d)
    }
}

impl IntegrityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries: max_entries.max(1),
            evicted_count: 0,
            anchor_prev_hash: Blake3Hash::ZERO,
            contiguous_cache: OnceLock::new(),
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    pub fn total_count(&self) -> u64 {
        self.evicted_count.saturating_add(self.entries.len() as u64)
    }

    pub fn append_postcard<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        payload: &T,
    ) -> Result<&LedgerEntry, IntegrityError> {
        Ok(self.append(kind, blake3_hash_postcard(payload)?))
    }

    pub fn head(&self) -> Blake3Hash {
        self.entries
            .back()
            .map_or(self.anchor_prev_hash, |e| e.entry_hash)
    }

    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
        seq.checked_sub(self.evicted_count)
            .and_then(|off| usize::try_from(off).ok())
            .and_then(|i| self.entries.get(i))
    }

    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, LedgerEntry> {
        self.entries.iter()
    }

    pub fn as_slices(&self) -> (&[LedgerEntry], &[LedgerEntry]) {
        self.entries.as_slices()
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        let (front, back) = self.entries.as_slices();
        if back.is_empty() {
            return front;
        }
        self.contiguous_cache
            .get_or_init(|| self.entries.iter().cloned().collect())
            .as_slice()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
        Self::from_postcard_verified_with_limits(bytes, LedgerDecodeLimits::default())
    }

    pub fn from_postcard_verified_with_limits(
        bytes: &[u8],
        limits: LedgerDecodeLimits,
    ) -> Result<Self, IntegrityError> {
        if bytes.len() > limits.max_bytes {
            return Err(IntegrityError::LimitExceeded {
                kind: "ledger bytes",
                limit: limits.max_bytes,
                actual: bytes.len(),
            });
        }
        if let Some(claimed) = peek_postcard_seq_len(bytes)
            && claimed > limits.max_entries
        {
            return Err(IntegrityError::LimitExceeded {
                kind: "ledger entries",
                limit: limits.max_entries,
                actual: claimed,
            });
        }
        let mut limit_err = None;
        let l = decode_postcard_with_seed(
            BoundedLedgerSeed {
                limits,
                limit_err: &mut limit_err,
            },
            bytes,
        )
        .map_err(|e| {
            limit_err.take().unwrap_or_else(|| match e {
                postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization(
                    "unexpected trailing or malformed bytes after ledger".into(),
                ),
                other => ser_err(other),
            })
        })?;
        l.verify()?;
        Ok(l)
    }

    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
        let _ = self.contiguous_cache.take();
        let seq = self.total_count();
        let prev_hash = self.head();
        let kind = kind.into();
        let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
        if self.entries.len() >= self.max_entries
            && let Some(evicted) = self.entries.pop_front()
        {
            self.evicted_count = self.evicted_count.saturating_add(1);
            self.anchor_prev_hash = evicted.entry_hash;
        }
        self.entries.push_back(LedgerEntry {
            seq,
            prev_hash,
            payload_hash,
            kind,
            entry_hash,
        });
        self.entries.back().expect("pushed")
    }

    pub fn verify(&self) -> Result<(), IntegrityError> {
        let mut prev = self.anchor_prev_hash;
        for (index, e) in self.entries.iter().enumerate() {
            let expected_seq = self.evicted_count.saturating_add(index as u64);
            if e.seq != expected_seq {
                return Err(IntegrityError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    actual: e.seq,
                });
            }
            if e.prev_hash != prev {
                return Err(IntegrityError::BrokenLink {
                    index,
                    expected: prev,
                    actual: e.prev_hash,
                });
            }
            let expected =
                LedgerEntry::compute_entry_hash(e.seq, &e.prev_hash, &e.payload_hash, &e.kind);
            if e.entry_hash != expected {
                return Err(IntegrityError::EntryHashMismatch {
                    index,
                    expected,
                    actual: e.entry_hash,
                });
            }
            prev = e.entry_hash;
        }
        Ok(())
    }
}

#[cfg(feature = "pqc")]
mod pqc_ledger {
    use super::*;
    use crate::pqc::{
        MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
        decode_versioned_postcard,
    };
    use crate::sidecar_path_for;
    use std::path::{Path, PathBuf};

    const LEDGER_CHECKPOINT_VERSION: u16 = 1;
    const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
    const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";
    const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LedgerCheckpoint {
        pub version: u16,
        pub entry_count: u64,
        pub head_hash: Blake3Hash,
        pub key_id: Blake3Hash,
        pub signature: MlDsa65Signature,
    }

    impl LedgerCheckpoint {
        pub fn signing_payload(
            v: u16,
            n: u64,
            head: &Blake3Hash,
            key_id: &Blake3Hash,
        ) -> Blake3Hash {
            let mut h = Blake3Hasher::new();
            h.update(LEDGER_CHECKPOINT_DOMAIN)
                .update(&v.to_le_bytes())
                .update(&n.to_le_bytes())
                .update(head.as_bytes())
                .update(key_id.as_bytes());
            h.finalize()
        }

        pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
            encode_postcard(self).map_err(ser_err)
        }

        pub fn sidecar_path_for(p: &Path) -> PathBuf {
            sidecar_path_for(p, LEDGER_CHECKPOINT_SIDECAR_EXT)
        }

        pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
            decode_versioned_postcard(
                bytes,
                LEDGER_CHECKPOINT_VERSION,
                |cp: &Self| cp.version,
                "ledger checkpoint",
            )
        }
    }

    impl IntegrityLedger {
        #[cfg(not(target_arch = "wasm32"))]
        pub fn sign_checkpoint(
            &self,
            sk: &MlDsa65SecretKey,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.build_cp(sk, |m, c| sk.sign(m, c))
        }

        pub fn sign_checkpoint_deterministic(
            &self,
            sk: &MlDsa65SecretKey,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.build_cp(sk, |m, c| sk.sign_deterministic(m, c))
        }

        fn build_cp(
            &self,
            sk: &MlDsa65SecretKey,
            sign: impl FnOnce(&[u8], &[u8]) -> Result<MlDsa65Signature, IntegrityError>,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.verify()?;
            let entry_count = self.total_count();
            let head_hash = self.head();
            let key_id = sk.public_key().key_id();
            let payload = LedgerCheckpoint::signing_payload(
                LEDGER_CHECKPOINT_VERSION,
                entry_count,
                &head_hash,
                &key_id,
            );
            Ok(LedgerCheckpoint {
                version: LEDGER_CHECKPOINT_VERSION,
                entry_count,
                head_hash,
                key_id,
                signature: sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?,
            })
        }

        pub fn verify_checkpoint(
            &self,
            cp: &LedgerCheckpoint,
            pk: &MlDsa65PublicKey,
        ) -> Result<(), IntegrityError> {
            if cp.version != LEDGER_CHECKPOINT_VERSION {
                return Err(IntegrityError::Serialization(format!(
                    "unsupported ledger checkpoint version {}",
                    cp.version
                )));
            }
            self.verify()?;
            let actual_count = self.total_count();
            if cp.entry_count != actual_count {
                return Err(IntegrityError::SequenceMismatch {
                    index: self.entries.len(),
                    expected: cp.entry_count,
                    actual: actual_count,
                });
            }
            let actual_head = self.head();
            if cp.head_hash != actual_head {
                return Err(IntegrityError::DigestMismatch {
                    label: "ledger checkpoint head".into(),
                    expected: cp.head_hash,
                    actual: actual_head,
                });
            }
            if cp.key_id != pk.key_id() {
                return Err(IntegrityError::VerificationFailed);
            }
            let payload = LedgerCheckpoint::signing_payload(
                cp.version,
                cp.entry_count,
                &cp.head_hash,
                &cp.key_id,
            );
            pk.verify_strict(payload.as_bytes(), &cp.signature, LEDGER_CHECKPOINT_CONTEXT)
        }
    }

    // -----------------------------------------------------------------------
    // Postcard-framed durable ledger (in-memory & append-only file with sync_data)
    // -----------------------------------------------------------------------

    /// A single framed record in a postcard-framed audit ledger stream:
    /// encoded on disk as `[u32 little-endian length][postcard bytes]`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum LedgerFrame {
        Entry(LedgerEntry),
        Checkpoint(LedgerCheckpoint),
    }

    /// Tip state of a verified framed ledger.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct LedgerTip {
        pub height: u64,
        pub head: Blake3Hash,
        pub signed_height: u64,
    }

    pub fn encode_frame(frame: &LedgerFrame) -> Result<Vec<u8>, IntegrityError> {
        let body = encode_postcard(frame).map_err(ser_err)?;
        let len = u32::try_from(body.len()).map_err(ser_err)?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode_frames(bytes: &[u8]) -> Result<Vec<LedgerFrame>, IntegrityError> {
        let mut frames = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let offset = bytes.len() - rest.len();
            let cut = IntegrityError::Truncated { offset };
            let (len_bytes, tail) = rest.split_first_chunk::<4>().ok_or(cut.clone())?;
            let len = usize::try_from(u32::from_le_bytes(*len_bytes)).map_err(|_| cut.clone())?;
            let (body, tail) = tail.split_at_checked(len).ok_or(cut)?;
            frames.push(cordis_core::codec::decode_postcard(body).map_err(ser_err)?);
            rest = tail;
        }
        Ok(frames)
    }

    /// Verifies every hash, sequence link, and ML-DSA-65 checkpoint signature from genesis to tip.
    pub fn verify_frames<'a>(
        frames: impl IntoIterator<Item = &'a LedgerFrame>,
        pk: &MlDsa65PublicKey,
    ) -> Result<LedgerTip, IntegrityError> {
        let mut tip = LedgerTip::default();
        let expected_key_id = pk.key_id();
        for frame in frames {
            match frame {
                LedgerFrame::Entry(e) => {
                    let index = usize::try_from(tip.height).unwrap_or(usize::MAX);
                    if e.seq != tip.height {
                        return Err(IntegrityError::SequenceMismatch {
                            index,
                            expected: tip.height,
                            actual: e.seq,
                        });
                    }
                    if e.prev_hash != tip.head {
                        return Err(IntegrityError::BrokenLink {
                            index,
                            expected: tip.head,
                            actual: e.prev_hash,
                        });
                    }
                    let expected = LedgerEntry::compute_entry_hash(
                        e.seq,
                        &e.prev_hash,
                        &e.payload_hash,
                        &e.kind,
                    );
                    if e.entry_hash != expected {
                        return Err(IntegrityError::EntryHashMismatch {
                            index,
                            expected,
                            actual: e.entry_hash,
                        });
                    }
                    tip.height = tip.height.saturating_add(1);
                    tip.head = e.entry_hash;
                }
                LedgerFrame::Checkpoint(cp) => {
                    let forged = IntegrityError::ForgedCheckpoint {
                        height: cp.entry_count,
                    };
                    if cp.version != LEDGER_CHECKPOINT_VERSION
                        || cp.entry_count != tip.height
                        || cp.head_hash != tip.head
                        || cp.key_id != expected_key_id
                    {
                        return Err(forged);
                    }
                    let payload = LedgerCheckpoint::signing_payload(
                        cp.version,
                        cp.entry_count,
                        &cp.head_hash,
                        &cp.key_id,
                    );
                    pk.verify_strict(payload.as_bytes(), &cp.signature, LEDGER_CHECKPOINT_CONTEXT)
                        .map_err(|_| forged)?;
                    tip.signed_height = tip.height;
                }
            }
        }
        Ok(tip)
    }

    /// Append-only BLAKE3-chained, ML-DSA-65 checkpointed audit ledger supporting both
    /// in-memory operation and durable on-disk persistence with `sync_data()` on checkpoints
    /// and fail-closed startup verification.
    pub struct DurableLedger {
        keypair: MlDsa65Keypair,
        checkpoint_every: u64,
        tip: LedgerTip,
        frames: Vec<LedgerFrame>,
        #[cfg(not(target_arch = "wasm32"))]
        file: Option<std::fs::File>,
    }

    impl fmt::Debug for DurableLedger {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DurableLedger")
                .field("tip", &self.tip)
                .field("checkpoint_every", &self.checkpoint_every)
                .finish_non_exhaustive()
        }
    }

    impl DurableLedger {
        pub fn in_memory(
            keypair: MlDsa65Keypair,
            checkpoint_every: u64,
        ) -> Result<Self, IntegrityError> {
            if checkpoint_every == 0 {
                return Err(IntegrityError::Serialization(
                    "checkpoint_every must be at least 1".into(),
                ));
            }
            Ok(Self {
                keypair,
                checkpoint_every,
                tip: LedgerTip::default(),
                frames: Vec::new(),
                #[cfg(not(target_arch = "wasm32"))]
                file: None,
            })
        }

        /// Opens or creates an append-only durable ledger file.
        ///
        /// If the file already exists, every existing frame and checkpoint is verified
        /// against `keypair.public_key()` before returning; any truncation, hash break,
        /// or forged checkpoint fails closed without modifying the file.
        #[cfg(not(target_arch = "wasm32"))]
        pub fn open(
            path: impl AsRef<Path>,
            keypair: MlDsa65Keypair,
            checkpoint_every: u64,
        ) -> Result<Self, IntegrityError> {
            use std::fs::OpenOptions;
            if checkpoint_every == 0 {
                return Err(IntegrityError::Serialization(
                    "checkpoint_every must be at least 1".into(),
                ));
            }
            let path = path.as_ref();
            let tip = if path.exists() {
                let raw = std::fs::read(path).map_err(|e| IntegrityError::Io(e.to_string()))?;
                let frames = decode_frames(&raw)?;
                verify_frames(&frames, keypair.public_key())?
            } else {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| IntegrityError::Io(e.to_string()))?;
                }
                LedgerTip::default()
            };
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| IntegrityError::Io(e.to_string()))?;
            Ok(Self {
                keypair,
                checkpoint_every,
                tip,
                frames: Vec::new(),
                file: Some(file),
            })
        }

        pub fn tip(&self) -> LedgerTip {
            self.tip
        }

        pub fn public_key(&self) -> &MlDsa65PublicKey {
            self.keypair.public_key()
        }

        /// In-memory frames (empty when backed by a file).
        pub fn frames(&self) -> &[LedgerFrame] {
            &self.frames
        }

        fn write_frame(&mut self, frame: LedgerFrame) -> Result<(), IntegrityError> {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(file) = &mut self.file {
                use std::io::Write;
                let encoded = encode_frame(&frame)?;
                file.write_all(&encoded)
                    .and_then(|()| file.flush())
                    .map_err(|e| IntegrityError::Io(e.to_string()))?;
                return Ok(());
            }
            self.frames.push(frame);
            Ok(())
        }

        pub fn append(
            &mut self,
            kind: impl Into<String>,
            payload_hash: Blake3Hash,
        ) -> Result<LedgerEntry, IntegrityError> {
            let seq = self.tip.height;
            let prev_hash = self.tip.head;
            let kind = kind.into();
            let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
            let entry = LedgerEntry {
                seq,
                prev_hash,
                payload_hash,
                kind,
                entry_hash,
            };
            self.write_frame(LedgerFrame::Entry(entry.clone()))?;
            self.tip.height = seq.saturating_add(1);
            self.tip.head = entry_hash;
            if self.tip.height.saturating_sub(self.tip.signed_height) >= self.checkpoint_every {
                self.checkpoint()?;
            }
            Ok(entry)
        }

        pub fn append_postcard<T: Serialize>(
            &mut self,
            kind: impl Into<String>,
            payload: &T,
        ) -> Result<LedgerEntry, IntegrityError> {
            self.append(kind, blake3_hash_postcard(payload)?)
        }

        pub fn checkpoint(&mut self) -> Result<Option<LedgerCheckpoint>, IntegrityError> {
            if self.tip.signed_height == self.tip.height {
                return Ok(None);
            }
            let key_id = self.keypair.public_key().key_id();
            let payload = LedgerCheckpoint::signing_payload(
                LEDGER_CHECKPOINT_VERSION,
                self.tip.height,
                &self.tip.head,
                &key_id,
            );
            #[cfg(not(target_arch = "wasm32"))]
            let signature = self
                .keypair
                .secret_key()
                .sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?;
            #[cfg(target_arch = "wasm32")]
            let signature = self
                .keypair
                .secret_key()
                .sign_deterministic(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?;
            let cp = LedgerCheckpoint {
                version: LEDGER_CHECKPOINT_VERSION,
                entry_count: self.tip.height,
                head_hash: self.tip.head,
                key_id,
                signature,
            };
            self.write_frame(LedgerFrame::Checkpoint(cp.clone()))?;
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(file) = &self.file {
                file.sync_data()
                    .map_err(|e| IntegrityError::Io(e.to_string()))?;
            }
            self.tip.signed_height = self.tip.height;
            Ok(Some(cp))
        }
    }
}

#[cfg(feature = "pqc")]
pub use pqc_ledger::*;
