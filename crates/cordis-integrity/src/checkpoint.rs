use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, encode_postcard_bounded};
use crate::envelope::{SignedEnvelope, SignedEnvelopeRef, decode_signed_envelope_wire};
use crate::error::{IntegrityError, check_digest, check_version, de_bounded_str, map_decode_err, ser_err};
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::ledger::IntegrityLedger;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof};
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs};
use crate::trust_store::{KeyRoles, TrustStore};

pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";
const C2SP_SIG_PREFIX: &str = "\u{2014} ";
const C2SP_EXT_PREFIX: &str = "cordis ";
const C2SP_KEY_HASH_LEN: usize = 4;
const MAX_C2SP_CANDIDATE_SIGNATURES: usize = 16;
const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_DEC: [u8; 256] = {
  let mut t = [0xFFu8; 256];
  let mut i = 0u8;
  while i < 64 {
    t[B64_ENC[i as usize] as usize] = i;
    i += 1;
  }
  t
};

fn encode_base64_standard(bytes: &[u8]) -> String {
  let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
  let (chunks, rem) = bytes.as_chunks::<3>();
  for &[a, b, c] in chunks {
    let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
    out.extend_from_slice(&[B64_ENC[((n >> 18) & 63) as usize], B64_ENC[((n >> 12) & 63) as usize], B64_ENC[((n >> 6) & 63) as usize], B64_ENC[(n & 63) as usize]]);
  }
  match rem {
    [a] => {
      let n = u32::from(*a) << 16;
      out.extend_from_slice(&[B64_ENC[((n >> 18) & 63) as usize], B64_ENC[((n >> 12) & 63) as usize], b'=', b'=']);
    }
    [a, b] => {
      let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
      out.extend_from_slice(&[B64_ENC[((n >> 18) & 63) as usize], B64_ENC[((n >> 12) & 63) as usize], B64_ENC[((n >> 6) & 63) as usize], b'=']);
    }
    _ => {}
  }
  String::from_utf8(out).unwrap_or_default()
}

fn decode_base64_standard(s: &str) -> Result<Vec<u8>, &'static str> {
  let b = s.as_bytes();
  if !b.len().is_multiple_of(4) {
    return Err("invalid base64 length");
  }
  let mut out = Vec::with_capacity((b.len() / 4) * 3);
  let (chunks, _) = b.as_chunks::<4>();
  for (idx, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
    let is_last = idx + 1 == chunks.len();
    let (v0, v1) = (B64_DEC[c0 as usize], B64_DEC[c1 as usize]);
    if (v0 | v1) >= 64 {
      return Err("invalid base64 byte");
    }
    if c2 == b'=' {
      if !is_last || c3 != b'=' {
        return Err("invalid base64 padding");
      }
      if (v1 & 0x0F) != 0 {
        return Err("non-canonical base64 trailing bits");
      }
      out.push((v0 << 2) | (v1 >> 4));
    } else if c3 == b'=' {
      if !is_last {
        return Err("invalid base64 padding");
      }
      let v2 = B64_DEC[c2 as usize];
      if v2 >= 64 {
        return Err("invalid base64 byte");
      }
      if (v2 & 0x03) != 0 {
        return Err("non-canonical base64 trailing bits");
      }
      out.push((v0 << 2) | (v1 >> 4));
      out.push((v1 << 4) | (v2 >> 2));
    } else {
      let (v2, v3) = (B64_DEC[c2 as usize], B64_DEC[c3 as usize]);
      if (v2 | v3) >= 64 {
        return Err("invalid base64 byte");
      }
      out.push((v0 << 2) | (v1 >> 4));
      out.push((v1 << 4) | (v2 >> 2));
      out.push((v2 << 6) | v3);
    }
  }
  Ok(out)
}

/// Verification key source for [`VerifyPolicy`].
#[derive(Debug, Clone, Copy)]
pub enum VerifyKey<'a> {
  PublicKey(&'a MlDsa65PublicKey),
  TrustStore(&'a TrustStore),
}

/// Consolidated verification policy for [`LedgerCheckpoint`] and [`IntegrityLedger`] checks.
#[derive(Debug, Clone, Copy)]
pub struct VerifyPolicy<'a> {
  pub origin: &'a str,
  pub key: VerifyKey<'a>,
  pub now_unix_secs: Option<u64>,
}

impl<'a> VerifyPolicy<'a> {
  pub const fn with_public_key(pk: &'a MlDsa65PublicKey) -> Self {
    Self { origin: DEFAULT_LEDGER_ORIGIN, key: VerifyKey::PublicKey(pk), now_unix_secs: None }
  }
  pub const fn with_trust_store(store: &'a TrustStore) -> Self {
    Self { origin: DEFAULT_LEDGER_ORIGIN, key: VerifyKey::TrustStore(store), now_unix_secs: None }
  }
  pub const fn with_origin(mut self, origin: &'a str) -> Self {
    self.origin = origin;
    self
  }
  pub const fn at(mut self, now_unix_secs: u64) -> Self {
    self.now_unix_secs = Some(now_unix_secs);
    self
  }
  fn resolve_key(&self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    match self.key {
      VerifyKey::PublicKey(pk) => (*key_id == pk.key_id()).then_some(pk).ok_or(IntegrityError::VerificationFailed),
      VerifyKey::TrustStore(store) => {
        let now = match self.now_unix_secs {
          Some(ts) => ts,
          None => current_unix_secs("VerifyPolicy::at")?,
        };
        store.resolve_key_for_role_at(key_id, KeyRoles::CHECKPOINT, now)
      }
    }
  }
}

fn validate_origin_len(len: usize) -> Result<(), IntegrityError> {
  if len == 0 {
    return Err(IntegrityError::Serialization("ledger checkpoint origin cannot be empty".into()));
  }
  if len > MAX_LEDGER_ORIGIN_BYTES {
    return Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: len });
  }
  Ok(())
}

fn validate_c2sp_origin(origin: &str) -> Result<(), IntegrityError> {
  validate_origin_len(origin.len())?;
  if origin.bytes().any(|b| b == b'\r' || b == b'\n') {
    return Err(ser_err("C2SP checkpoint origin must not contain CR or LF"));
  }
  Ok(())
}

fn validate_c2sp_signer_name(signer_name: &str) -> Result<(), IntegrityError> {
  if signer_name.is_empty() {
    return Err(ser_err("C2SP signer name cannot be empty"));
  }
  if signer_name.len() > MAX_LEDGER_ORIGIN_BYTES {
    return Err(IntegrityError::LimitExceeded { kind: "C2SP signer name bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: signer_name.len() });
  }
  if signer_name.chars().any(|c| c.is_whitespace() || c.is_control() || c == '+') {
    return Err(ser_err("C2SP signer name must not contain whitespace, control characters, or '+'"));
  }
  Ok(())
}

fn parse_canonical_u64(s: &str, label: &str) -> Result<u64, IntegrityError> {
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
    return Err(ser_err(format!("invalid C2SP {label}: {s:?}")));
  }
  s.parse::<u64>().map_err(|e| ser_err(format!("invalid C2SP {label}: {e}")))
}

fn parse_c2sp_ext_line(rest: &str) -> Result<(u16, Blake3Hash, Blake3Hash), IntegrityError> {
  let mut parts = rest.split(' ');
  let ver_str = parts.next().and_then(|s| s.strip_prefix("v=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing v="))?;
  let head_hex = parts.next().and_then(|s| s.strip_prefix("head=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing head="))?;
  let key_hex = parts.next().and_then(|s| s.strip_prefix("key=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing key="))?;
  if parts.next().is_some() {
    return Err(ser_err("invalid C2SP cordis extension: unexpected trailing field"));
  }
  let ver_u64 = parse_canonical_u64(ver_str, "version")?;
  let version = u16::try_from(ver_u64).map_err(|_| ser_err(format!("unsupported {LEDGER_CHECKPOINT_LABEL} version {ver_u64} (expected {LEDGER_CHECKPOINT_VERSION})")))?;
  check_version(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
  let head_hash = Blake3Hash::from_hex(head_hex)?;
  let key_id = Blake3Hash::from_hex(key_hex)?;
  Ok((version, head_hash, key_id))
}

fn de_bounded_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}

#[derive(Serialize)]
struct CheckpointBodyWire<'a> {
  origin: &'a str,
  entry_count: u64,
  head_hash: &'a Blake3Hash,
  merkle_root: &'a Blake3Hash,
}
#[derive(Deserialize)]
struct CheckpointBody {
  #[serde(deserialize_with = "de_bounded_origin")]
  origin: String,
  entry_count: u64,
  head_hash: Blake3Hash,
  merkle_root: Blake3Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCheckpoint {
  pub version: u16,
  pub origin: String,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
  pub merkle_root: Blake3Hash,
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
  candidate_signatures: Vec<MlDsa65Signature>,
}
impl Serialize for LedgerCheckpoint {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    SignedEnvelopeRef {
      version: self.version,
      key_id: &self.key_id,
      body: CheckpointBodyWire { origin: &self.origin, entry_count: self.entry_count, head_hash: &self.head_hash, merkle_root: &self.merkle_root },
      signature: &self.signature,
    }
    .serialize(s)
  }
}
impl<'de> Deserialize<'de> for LedgerCheckpoint {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    SignedEnvelope::<CheckpointBody>::deserialize(d).map(Self::from_envelope)
  }
}

impl LedgerCheckpoint {
  pub fn signing_payload_with_merkle_root(v: u16, origin: &str, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<448>::new();
    h.update(LEDGER_CHECKPOINT_DOMAIN);
    h.update(&v.to_le_bytes());
    h.update(&n.to_le_bytes());
    h.update(head.as_bytes());
    h.update(merkle_root.as_bytes());
    h.update(key_id.as_bytes());
    h.update_len_prefixed(origin.as_bytes());
    h.finalize()
  }
  fn from_envelope(env: SignedEnvelope<CheckpointBody>) -> Self {
    Self {
      version: env.version,
      origin: env.body.origin,
      entry_count: env.body.entry_count,
      head_hash: env.body.head_hash,
      merkle_root: env.body.merkle_root,
      key_id: env.key_id,
      signature: env.signature,
      candidate_signatures: Vec::new(),
    }
  }
  fn check_origin(&self, expected_origin: &str) -> Result<(), IntegrityError> {
    validate_origin_len(expected_origin.len())?;
    if self.origin != expected_origin {
      return Err(IntegrityError::OriginMismatch { expected: expected_origin.to_owned(), actual: self.origin.clone() });
    }
    Ok(())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    validate_origin_len(self.origin.len())?;
    encode_postcard_bounded(self, DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| map_decode_err(e, "postcard bytes", LEDGER_CHECKPOINT_LABEL))
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    decode_signed_envelope_wire(bytes, DEFAULT_MAX_POSTCARD_BYTES, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL, |r| {
      let origin_len = r.read_usize()?;
      validate_origin_len(origin_len)?;
      let origin = core::str::from_utf8(r.read_bytes(origin_len)?).map_err(|e| ser_err(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: {e}")))?.to_owned();
      Ok(CheckpointBody { origin, entry_count: r.read_varint_u64()?, head_hash: r.read_hash()?, merkle_root: r.read_hash()? })
    })
    .map(Self::from_envelope)
  }
  pub fn to_c2sp_body(&self) -> Result<String, IntegrityError> {
    validate_c2sp_origin(&self.origin)?;
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    let root_b64 = encode_base64_standard(self.merkle_root.as_bytes());
    Ok(format!("{}\n{}\n{}\n{}v={} head={} key={}\n", self.origin, self.entry_count, root_b64, C2SP_EXT_PREFIX, self.version, self.head_hash.to_hex(), self.key_id.to_hex()))
  }
  pub fn to_c2sp_note(&self, signer_name: &str) -> Result<String, IntegrityError> {
    validate_c2sp_signer_name(signer_name)?;
    let body = self.to_c2sp_body()?;
    let sig_bytes = self.signature.as_slice();
    let mut raw_sig = Vec::with_capacity(C2SP_KEY_HASH_LEN + sig_bytes.len());
    raw_sig.extend_from_slice(&self.key_id.as_bytes()[..C2SP_KEY_HASH_LEN]);
    raw_sig.extend_from_slice(sig_bytes);
    let sig_b64 = encode_base64_standard(&raw_sig);
    let mut note = String::with_capacity(body.len() + 1 + C2SP_SIG_PREFIX.len() + signer_name.len() + 1 + sig_b64.len() + 1);
    note.push_str(&body);
    note.push('\n');
    note.push_str(C2SP_SIG_PREFIX);
    note.push_str(signer_name);
    note.push(' ');
    note.push_str(&sig_b64);
    note.push('\n');
    if note.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP signed note bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: note.len() });
    }
    Ok(note)
  }
  pub fn from_c2sp_note(text: &str) -> Result<Self, IntegrityError> {
    if text.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP signed note bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: text.len() });
    }
    if text.as_bytes().contains(&b'\r') {
      return Err(ser_err("C2SP signed note must use LF line endings"));
    }
    let (body, sig_block) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP signed note missing blank-line separator"))?;
    let mut lines = body.split('\n');
    let origin = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing origin line"))?;
    validate_c2sp_origin(origin)?;
    let count_str = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing tree size line"))?;
    let entry_count = parse_canonical_u64(count_str, "tree size")?;
    let root_b64 = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing root hash line"))?;
    let root_bytes = decode_base64_standard(root_b64).map_err(|e| ser_err(format!("invalid C2SP root hash base64: {e}")))?;
    let merkle_root = Blake3Hash::try_from_slice(&root_bytes)?;

    let mut ext: Option<(u16, Blake3Hash, Blake3Hash)> = None;
    for line in lines {
      if line.is_empty() {
        return Err(ser_err("C2SP checkpoint body must not contain empty lines"));
      }
      if let Some(rest) = line.strip_prefix(C2SP_EXT_PREFIX) {
        if ext.is_some() {
          return Err(ser_err("duplicate C2SP cordis extension line"));
        }
        ext = Some(parse_c2sp_ext_line(rest)?);
      } else {
        return Err(ser_err("unexpected unauthenticated C2SP checkpoint extension line"));
      }
    }
    let (version, head_hash, key_id) = ext.ok_or_else(|| ser_err("C2SP checkpoint missing cordis extension line"))?;

    let sig_block = sig_block.strip_suffix('\n').ok_or_else(|| ser_err("C2SP signed note signature block must end with newline"))?;
    if sig_block.is_empty() {
      return Err(ser_err("C2SP signed note has empty signature block"));
    }
    let expected_key_hash = &key_id.as_bytes()[..C2SP_KEY_HASH_LEN];
    let mut candidates: Vec<MlDsa65Signature> = Vec::new();
    let mut first_len_err: Option<IntegrityError> = None;
    for sig_line in sig_block.split('\n') {
      let rest = sig_line.strip_prefix(C2SP_SIG_PREFIX).ok_or_else(|| ser_err("C2SP signature line missing em-dash prefix"))?;
      let (signer_name, sig_b64) = rest.split_once(' ').ok_or_else(|| ser_err("C2SP signature line missing space after signer name"))?;
      validate_c2sp_signer_name(signer_name)?;
      if sig_b64.is_empty() {
        return Err(ser_err("C2SP signature line missing base64 payload"));
      }
      let decoded = decode_base64_standard(sig_b64).map_err(|e| ser_err(format!("invalid C2SP signature base64: {e}")))?;
      if decoded.len() < C2SP_KEY_HASH_LEN {
        return Err(ser_err("C2SP signature payload truncated before 4-byte key hash"));
      }
      if &decoded[..C2SP_KEY_HASH_LEN] == expected_key_hash {
        match MlDsa65Signature::try_from_slice(&decoded[C2SP_KEY_HASH_LEN..]) {
          Ok(sig) => {
            if !candidates.contains(&sig) {
              if candidates.len() >= MAX_C2SP_CANDIDATE_SIGNATURES {
                return Err(IntegrityError::LimitExceeded { kind: "C2SP candidate signatures", limit: MAX_C2SP_CANDIDATE_SIGNATURES, actual: candidates.len() + 1 });
              }
              candidates.push(sig);
            }
          }
          Err(err) => {
            first_len_err.get_or_insert(err);
          }
        }
      }
    }
    let mut iter = candidates.into_iter();
    let signature = match iter.next() {
      Some(sig) => sig,
      None => return Err(first_len_err.unwrap_or_else(|| ser_err("C2SP signed note missing signature matching checkpoint key_id"))),
    };
    let candidate_signatures = iter.collect();
    Ok(Self { version, origin: origin.to_owned(), entry_count, head_hash, merkle_root, key_id, signature, candidate_signatures })
  }
  pub fn from_c2sp_note_verified(text: &str, policy: &VerifyPolicy<'_>) -> Result<Self, IntegrityError> {
    let mut cp = Self::from_c2sp_note(text)?;
    let pk = cp.resolve_verified_key(policy)?;
    let verified_sig = cp.find_verified_signature(pk)?.clone();
    cp.signature = verified_sig;
    cp.candidate_signatures.clear();
    Ok(cp)
  }
  #[inline]
  fn resolve_verified_key<'a>(&self, policy: &VerifyPolicy<'a>) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.check_origin(policy.origin)?;
    policy.resolve_key(&self.key_id)
  }
  fn find_verified_signature(&self, pk: &MlDsa65PublicKey) -> Result<&MlDsa65Signature, IntegrityError> {
    validate_origin_len(self.origin.len())?;
    let digest = Self::signing_payload_with_merkle_root(self.version, &self.origin, self.entry_count, &self.head_hash, &self.merkle_root, &self.key_id);
    for sig in core::iter::once(&self.signature).chain(self.candidate_signatures.iter()) {
      if pk.verify_strict(digest.as_bytes(), sig, LEDGER_CHECKPOINT_CONTEXT).is_ok() {
        return Ok(sig);
      }
    }
    Err(IntegrityError::VerificationFailed)
  }
  fn verify_with_resolved(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.find_verified_signature(pk).map(|_| ())
  }
  pub fn verify(&self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    self.verify_with_resolved(self.resolve_verified_key(policy)?)
  }
  pub fn verify_inclusion(&self, proof: &MerkleInclusionProof, entry_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    if proof.tree_size != self.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.tree_size });
    }
    proof.verify_inclusion(entry_hash, &self.merkle_root)
  }
  pub fn verify_consistency_from(&self, earlier: &Self, proof: &MerkleConsistencyProof) -> Result<(), IntegrityError> {
    if self.origin != earlier.origin {
      return Err(IntegrityError::OriginMismatch { expected: earlier.origin.clone(), actual: self.origin.clone() });
    }
    if proof.old_size != earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: earlier.entry_count, actual: proof.old_size });
    }
    if proof.new_size != self.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.new_size });
    }
    proof.verify_consistency(&earlier.merkle_root, &self.merkle_root)
  }
}

impl IntegrityLedger {
  fn build_cp(&self, sk: &MlDsa65SecretKey, origin: &str, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
    validate_origin_len(origin.len())?;
    self.ensure_verified()?;
    SignedEnvelope::sign_with(
      sk,
      LEDGER_CHECKPOINT_VERSION,
      CheckpointBody { origin: origin.to_owned(), entry_count: self.total_count(), head_hash: self.head(), merkle_root: self.merkle_root() },
      |v, k, body| LedgerCheckpoint::signing_payload_with_merkle_root(v, &body.origin, body.entry_count, &body.head_hash, &body.merkle_root, k),
      LEDGER_CHECKPOINT_CONTEXT,
      deterministic,
    )
    .map(LedgerCheckpoint::from_envelope)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, false)
  }
  pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_checkpoint_for_origin(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, origin, false)
  }
  pub fn sign_checkpoint_for_origin_deterministic(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, origin, true)
  }
  pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    cp.check_origin(policy.origin)?;
    let actual_count = self.total_count();
    if cp.entry_count != actual_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: actual_count });
    }
    check_digest("ledger checkpoint head", cp.head_hash, self.head())?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, self.merkle_root())?;
    let pk = policy.resolve_key(&cp.key_id)?;
    self.ensure_verified()?;
    cp.verify_with_resolved(pk)
  }
  fn verify_prefix_with_root(&self, cp: &LedgerCheckpoint) -> Result<(), IntegrityError> {
    self.verify_prefix(cp.entry_count, &cp.head_hash)?;
    let actual_root = self.merkle_root_at(cp.entry_count).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: cp.entry_count, actual: self.evicted_count() })?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, actual_root)
  }
  pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = earlier.resolve_verified_key(policy)?;
    self.verify_prefix_with_root(earlier)?;
    earlier.verify_with_resolved(pk)
  }
  pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let (earlier_pk, newer_pk) = (earlier.resolve_verified_key(policy)?, newer.resolve_verified_key(policy)?);
    if newer.entry_count < earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: earlier.entry_count, actual: newer.entry_count });
    }
    if newer.entry_count == earlier.entry_count && (newer.head_hash != earlier.head_hash || newer.merkle_root != earlier.merkle_root) {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash });
    }
    self.verify_prefix_with_root(earlier)?;
    self.verify_prefix_with_root(newer)?;
    earlier.verify_with_resolved(earlier_pk)?;
    newer.verify_with_resolved(newer_pk)
  }
}
