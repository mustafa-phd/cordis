#![forbid(unsafe_code)]

#[cfg(feature = "ledger")]
use cordis_integrity::IntegrityError;
#[cfg(feature = "ledger")]
use cordis_integrity::codec::encode_postcard;
#[cfg(feature = "hash")]
use cordis_integrity::{Blake3Hash, Blake3HashFlavor, Blake3Hasher, blake3_hash};
#[cfg(feature = "ledger")]
use cordis_integrity::{IntegrityLedger, LedgerEntry, LedgerLimits};

// ---------------------------------------------------------------------------
// 1. compute_entry_hash boundary lengths at 64/65 bytes and 256/257 bytes
// ---------------------------------------------------------------------------

#[cfg(feature = "ledger")]
fn reference_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger:v1\0").update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
  h.finalize()
}

#[cfg(feature = "ledger")]
fn deterministic_ascii_kind(len: usize) -> String {
  const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
  let mut out = String::with_capacity(len);
  for i in 0..len {
    out.push(ALPHABET[(i * 7 + 3) % ALPHABET.len()] as char);
  }
  out
}

#[cfg(feature = "ledger")]
#[test]
fn compute_entry_hash_boundary_lengths_64_65_and_256_257() {
  let payload = blake3_hash(b"boundary-payload");
  let boundary_lens = [0usize, 63, 64, 65, 255, 256, 257];

  // 1. Standalone entry at each exact boundary length: matches streaming reference,
  //    is deterministic, and is sensitive to single-byte flips at first and last byte.
  let mut single_hashes = Vec::with_capacity(boundary_lens.len());
  for &len in &boundary_lens {
    let kind = deterministic_ascii_kind(len);
    assert_eq!(kind.len(), len);

    let mut l1 = IntegrityLedger::new();
    let e1 = l1.append(&kind, payload).unwrap().clone();
    let expected = reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind);
    assert_eq!(e1.entry_hash, expected, "kind len {len} must match canonical streaming hash");

    let mut l2 = IntegrityLedger::new();
    let e2 = l2.append(&kind, payload).unwrap().clone();
    assert_eq!(e1.entry_hash, e2.entry_hash, "kind len {len} must be deterministic");
    single_hashes.push((len, e1.entry_hash));

    if len > 0 {
      for flip_idx in [0usize, len - 1] {
        let mut flipped = kind.as_bytes().to_vec();
        flipped[flip_idx] = if flipped[flip_idx] == b'Z' { b'Y' } else { b'Z' };
        let flipped_kind = String::from_utf8(flipped).unwrap();
        let mut lf = IntegrityLedger::new();
        let ef = lf.append(&flipped_kind, payload).unwrap().clone();
        assert_ne!(ef.entry_hash, e1.entry_hash, "flipping byte {flip_idx} of {len}-byte kind must change entry_hash");
        assert_eq!(ef.entry_hash, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &flipped_kind));
      }
    }
  }

  // 2. Adjacent boundary pairs (64 vs 65, 256 vs 257) produce distinct hashes even when
  //    the longer kind extends the shorter kind by a single byte.
  for (lo, hi) in [(64usize, 65usize), (256usize, 257usize)] {
    let kind_lo = deterministic_ascii_kind(lo);
    let mut kind_hi = kind_lo.clone();
    kind_hi.push('X');
    assert_eq!(kind_lo.len(), lo);
    assert_eq!(kind_hi.len(), hi);

    let mut l_lo = IntegrityLedger::new();
    let h_lo = l_lo.append(&kind_lo, payload).unwrap().entry_hash;
    let mut l_hi = IntegrityLedger::new();
    let h_hi = l_hi.append(&kind_hi, payload).unwrap().entry_hash;
    assert_ne!(h_lo, h_hi, "adjacent boundary lengths {lo} and {hi} must produce distinct hashes");
    assert_eq!(h_lo, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind_lo));
    assert_eq!(h_hi, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind_hi));
  }

  // 3. Multi-entry ledger spanning all boundary lengths verifies and round-trips cleanly.
  let mut chained = IntegrityLedger::new();
  for (i, &len) in boundary_lens.iter().enumerate() {
    let kind = deterministic_ascii_kind(len);
    let p = blake3_hash(&(i as u64).to_le_bytes());
    let prev = chained.head();
    let entry = chained.append(&kind, p).unwrap().clone();
    assert_eq!(entry.entry_hash, reference_entry_hash(i as u64, &prev, &p, &kind));
  }
  assert!(chained.verify().is_ok());
  let wire = chained.to_postcard().unwrap();
  let rt = IntegrityLedger::from_postcard_verified(&wire).unwrap();
  assert_eq!(rt, chained);

  // 4. Tampering the final byte of each critical boundary entry (64, 65, 256, 257) on the wire
  //    is caught by from_postcard_verified with EntryHashMismatch at the exact entry index.
  for target_idx in [2usize, 3, 5, 6] {
    assert!(matches!(boundary_lens[target_idx], 64 | 65 | 256 | 257));
    let (ev, anchor, peaks, mut entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = cordis_integrity::codec::decode_postcard(&wire).unwrap();
    let mut kb = entries[target_idx].kind.as_bytes().to_vec();
    let last = kb.len() - 1;
    kb[last] = if kb[last] == b'Q' { b'R' } else { b'Q' };
    entries[target_idx].kind = String::from_utf8(kb).unwrap();
    let tampered_wire = encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap();
    assert!(
      matches!(IntegrityLedger::from_postcard_verified(&tampered_wire), Err(IntegrityError::EntryHashMismatch { index, .. }) if index == target_idx),
      "tampering final byte of {}-byte kind at index {target_idx} must fail verification",
      boundary_lens[target_idx]
    );
  }
}

// ---------------------------------------------------------------------------
// 2. BufferedBlake3Flavor boundary lengths at 63/64/65 bytes
// ---------------------------------------------------------------------------

#[cfg(feature = "hash")]
fn assert_update_postcard_matches_reference<T: serde::Serialize + ?Sized>(value: &T, expected_wire_len: usize) {
  let wire = postcard::to_allocvec(value).unwrap();
  assert_eq!(wire.len(), expected_wire_len, "postcard wire length must hit exact boundary {expected_wire_len}");

  let expected_ref = Blake3Hash::from_bytes(*blake3::hash(&wire).as_bytes());
  assert_eq!(expected_ref, blake3_hash(&wire));

  // BufferedBlake3Flavor via Blake3Hasher::update_postcard
  let mut buffered = Blake3Hasher::new();
  buffered.update_postcard(value).unwrap();
  assert_eq!(buffered.finalize(), expected_ref);

  // Unbuffered Blake3HashFlavor cross-check
  let mut unbuffered = Blake3Hasher::new();
  postcard::serialize_with_flavor(value, Blake3HashFlavor::new(&mut unbuffered)).unwrap();
  assert_eq!(unbuffered.finalize(), expected_ref);

  // With domain prefix before update_postcard
  const DOMAIN: &[u8] = b"cordis:integrity:buffered-flavor-boundary:v1\0";
  let mut ref_dom = blake3::Hasher::new();
  ref_dom.update(DOMAIN);
  ref_dom.update(&wire);
  let expected_dom = Blake3Hash::from_bytes(*ref_dom.finalize().as_bytes());

  let mut buffered_dom = Blake3Hasher::new();
  buffered_dom.update(DOMAIN);
  buffered_dom.update_postcard(value).unwrap();
  assert_eq!(buffered_dom.finalize(), expected_dom);
}

#[cfg(feature = "hash")]
struct TupleBytes<const N: usize>([u8; N]);

#[cfg(feature = "hash")]
impl<const N: usize> serde::Serialize for TupleBytes<N> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeTuple as _;
    let mut tup = serializer.serialize_tuple(N)?;
    for b in &self.0 {
      tup.serialize_element(b)?;
    }
    tup.end()
  }
}

#[cfg(feature = "hash")]
#[test]
fn buffered_blake3_flavor_boundary_lengths_63_64_65() {
  // 1. Byte-at-a-time try_push path: TupleBytes<N> serializes N u8 elements without a length prefix.
  let arr63 = TupleBytes::<63>(std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1)));
  let arr64 = TupleBytes::<64>(std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(2)));
  let arr65 = TupleBytes::<65>(std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3)));
  let arr127 = TupleBytes::<127>(std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(4)));
  let arr128 = TupleBytes::<128>(std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5)));
  let arr129 = TupleBytes::<129>(std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(6)));

  assert_update_postcard_matches_reference(&arr63, 63);
  assert_update_postcard_matches_reference(&arr64, 64);
  assert_update_postcard_matches_reference(&arr65, 65);
  assert_update_postcard_matches_reference(&arr127, 127);
  assert_update_postcard_matches_reference(&arr128, 128);
  assert_update_postcard_matches_reference(&arr129, 129);

  // 2. try_extend path via &str (1-byte varint length + N UTF-8 bytes):
  //    - 62B str => 63B wire (fits in 64B buffer with 1B remaining)
  //    - 63B str => 64B wire (fills 64B buffer to exact capacity)
  //    - 64B str => 65B wire (flushes 1B prefix, then hashes 64B slice directly via inner.update)
  for str_len in [62usize, 63, 64] {
    let s: String = (0..str_len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    assert_update_postcard_matches_reference(s.as_str(), str_len + 1);
  }

  // 3. Mixed prefix + try_extend crossing the 64B buffer where data.len() < 64
  //    (hits flush() followed by re-buffering data into self.buf[..data.len()]).
  let prefix40 = TupleBytes::<40>(std::array::from_fn(|i| (i as u8).wrapping_add(0x20)));
  let tail22: String = (0..22).map(|i| (b'A' + (i % 26) as u8) as char).collect();
  let tail23: String = (0..23).map(|i| (b'A' + (i % 26) as u8) as char).collect();
  let tail24: String = (0..24).map(|i| (b'A' + (i % 26) as u8) as char).collect();
  // Wire lengths: 40 + 1 (varint) + 22/23/24 = 63 / 64 / 65 bytes.
  assert_update_postcard_matches_reference(&(&prefix40, tail22.as_str()), 63);
  assert_update_postcard_matches_reference(&(&prefix40, tail23.as_str()), 64);
  assert_update_postcard_matches_reference(&(&prefix40, tail24.as_str()), 65);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_postcard_matches_reference_at_63_64_65_bytes() {
  let mut ledger = IntegrityLedger::new();
  let p63 = TupleBytes::<63>(std::array::from_fn(|i| i as u8));
  let p64 = TupleBytes::<64>(std::array::from_fn(|i| (i as u8).wrapping_add(1)));
  let p65 = TupleBytes::<65>(std::array::from_fn(|i| (i as u8).wrapping_add(2)));

  let w63 = encode_postcard(&p63).unwrap();
  let w64 = encode_postcard(&p64).unwrap();
  let w65 = encode_postcard(&p65).unwrap();
  assert_eq!((w63.len(), w64.len(), w65.len()), (63, 64, 65));

  let e0 = ledger.append_postcard("b63", &p63).unwrap().clone();
  let e1 = ledger.append_postcard("b64", &p64).unwrap().clone();
  let e2 = ledger.append_postcard("b65", &p65).unwrap().clone();

  assert_eq!(e0.payload_hash, Blake3Hash::from_bytes(*blake3::hash(&w63).as_bytes()));
  assert_eq!(e1.payload_hash, Blake3Hash::from_bytes(*blake3::hash(&w64).as_bytes()));
  assert_eq!(e2.payload_hash, Blake3Hash::from_bytes(*blake3::hash(&w65).as_bytes()));

  let wire = ledger.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire).unwrap(), ledger);
}

#[cfg(feature = "ledger")]
fn assert_append_postcard_matches_ref<T: serde::Serialize + ?Sized>(ledger: &mut IntegrityLedger, kind: &str, value: &T, expected_wire_len: usize) {
  let wire = encode_postcard(value).unwrap();
  assert_eq!(wire.len(), expected_wire_len, "payload {kind} must hit exact wire length {expected_wire_len}");
  let expected = Blake3Hash::from_bytes(*blake3::hash(&wire).as_bytes());
  let entry = ledger.append_postcard(kind, &value).unwrap().clone();
  assert_eq!(entry.payload_hash, expected, "StackPostcardHashFlavor mismatch for {kind} ({expected_wire_len}B)");
}

#[cfg(feature = "ledger")]
#[test]
fn stack_postcard_hash_flavor_spill_boundaries_255_256_257() {
  let mut ledger = IntegrityLedger::new();

  // 1. Byte-at-a-time try_push across the 256-byte stack buffer spill boundary (and 512-byte multi-flush).
  let p255 = TupleBytes::<255>(std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1)));
  let p256 = TupleBytes::<256>(std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(2)));
  let p257 = TupleBytes::<257>(std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3)));
  let p511 = TupleBytes::<511>(std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(4)));
  let p512 = TupleBytes::<512>(std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5)));
  let p513 = TupleBytes::<513>(std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(6)));

  assert_append_postcard_matches_ref(&mut ledger, "push-255", &p255, 255);
  assert_append_postcard_matches_ref(&mut ledger, "push-256", &p256, 256);
  assert_append_postcard_matches_ref(&mut ledger, "push-257", &p257, 257);
  assert_append_postcard_matches_ref(&mut ledger, "push-511", &p511, 511);
  assert_append_postcard_matches_ref(&mut ledger, "push-512", &p512, 512);
  assert_append_postcard_matches_ref(&mut ledger, "push-513", &p513, 513);

  // 2. try_extend via &str (2-byte varint length prefix for lengths 128..16383):
  //    253B str -> 255B wire (fits in 256B stack buf with 1B remaining)
  //    254B str -> 256B wire (fills 256B stack buf exactly)
  //    255B str -> 257B wire (spills 2B prefix to boxed blake3::Hasher, re-buffers 255B < 256B)
  //    256B str -> 258B wire (spills 2B prefix, hashes 256B >= 256B directly into boxed hasher)
  for str_len in [253usize, 254, 255, 256] {
    let s: String = (0..str_len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    assert_append_postcard_matches_ref(&mut ledger, &format!("str-{str_len}"), s.as_str(), str_len + 2);
  }

  // 3. Mixed try_push prefix + try_extend crossing 256B (both data.len() < 256 re-buffer and data.len() >= 256 direct-hash).
  let prefix200 = TupleBytes::<200>(std::array::from_fn(|i| (i as u8).wrapping_add(0x10)));
  let tail54: String = (0..54).map(|i| (b'A' + (i % 26) as u8) as char).collect(); // 1B varint + 54B => 255B
  let tail55: String = (0..55).map(|i| (b'A' + (i % 26) as u8) as char).collect(); // 1B varint + 55B => 256B
  let tail56: String = (0..56).map(|i| (b'A' + (i % 26) as u8) as char).collect(); // 1B varint + 56B => 257B
  let tail260: String = (0..260).map(|i| (b'A' + (i % 26) as u8) as char).collect(); // 2B varint + 260B => 462B (direct-hash)
  assert_append_postcard_matches_ref(&mut ledger, "mix-255", &(&prefix200, tail54.as_str()), 255);
  assert_append_postcard_matches_ref(&mut ledger, "mix-256", &(&prefix200, tail55.as_str()), 256);
  assert_append_postcard_matches_ref(&mut ledger, "mix-257", &(&prefix200, tail56.as_str()), 257);
  assert_append_postcard_matches_ref(&mut ledger, "mix-direct-462", &(&prefix200, tail260.as_str()), 462);

  let wire = ledger.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire).unwrap(), ledger);
}

// ---------------------------------------------------------------------------
// 3. Canonical varint 10-byte overflow boundary on from_postcard_verified_with_limits
// ---------------------------------------------------------------------------

#[cfg(feature = "ledger")]
#[test]
fn ledger_from_postcard_verified_with_limits_10_byte_varint_boundaries() {
  const U64_MAX_VARINT: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
  const U64_MAX_MINUS_1_VARINT: [u8; 10] = [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
  // 10th byte == 0x02 sets the 65th bit (overflows u64).
  const OVERFLOW_10B_ALL_FF: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02];
  const OVERFLOW_10B_MIN: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
  // 11-byte varints (10 continuation bytes with MSB set + terminating byte).
  const OVERLONG_11B_LOW: [u8; 11] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
  const OVERLONG_11B_HIGH: [u8; 11] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
  // Non-canonical 10-byte encoding of 0.
  const NON_CANONICAL_10B_ZERO: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];

  assert_eq!(encode_postcard(&u64::MAX).unwrap(), U64_MAX_VARINT);
  assert_eq!(encode_postcard(&(u64::MAX - 1)).unwrap(), U64_MAX_MINUS_1_VARINT);

  let limits = LedgerLimits { max_entries: 16, max_bytes: 4096, max_kind_bytes: 64 };

  // 1. Valid 10-byte canonical varint (u64::MAX - 1) in both evicted_count and entry.seq succeeds.
  let evicted = u64::MAX - 1;
  let anchor = blake3_hash(b"max-10-byte-anchor");
  let payload_hash = blake3_hash(b"max-10-byte-payload");
  let kind = "k".to_owned();
  let entry_hash = reference_entry_hash(evicted, &anchor, &payload_hash, &kind);
  let valid_10b_wire = {
    let mut w = Vec::new();
    w.extend_from_slice(&U64_MAX_MINUS_1_VARINT); // evicted_count = u64::MAX - 1
    w.extend_from_slice(anchor.as_bytes());
    w.push(63); // evicted_peaks len = (u64::MAX - 1).count_ones() = 63
    w.extend_from_slice(&[0u8; 63 * 32]);
    w.push(0x01); // count = 1
    w.extend_from_slice(&U64_MAX_MINUS_1_VARINT); // seq = u64::MAX - 1
    w.extend_from_slice(anchor.as_bytes());
    w.extend_from_slice(payload_hash.as_bytes());
    w.push(0x01); // kind len = 1
    w.push(b'k');
    w.extend_from_slice(entry_hash.as_bytes());
    w
  };
  let decoded = IntegrityLedger::from_postcard_verified_with_limits(&valid_10b_wire, limits).unwrap();
  assert_eq!(decoded.evicted_count(), u64::MAX - 1);
  assert_eq!(decoded.total_count(), u64::MAX);
  assert_eq!(decoded.len(), 1);
  assert!(decoded.is_verified());

  // 2. Valid maximum 10-byte canonical varint (u64::MAX: 9x 0xFF + 0x01):
  //    Decodes cleanly as u64::MAX (NOT a varint Serialization error) and triggers the exact
  //    semantic/limit error in every wire position without panicking or allocating.

  // 2a. u64::MAX as evicted_count with 0 entries -> SequenceMismatch { index: 0, expected: u64::MAX, actual: 0 }.
  let mut max_evicted_empty = Vec::new();
  max_evicted_empty.extend_from_slice(&U64_MAX_VARINT);
  max_evicted_empty.extend_from_slice(anchor.as_bytes());
  max_evicted_empty.push(64); // evicted_peaks len = u64::MAX.count_ones() = 64
  max_evicted_empty.extend_from_slice(&[0u8; 64 * 32]);
  max_evicted_empty.push(0x00); // count = 0
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&max_evicted_empty, limits), Err(IntegrityError::SequenceMismatch { index: 0, expected: u64::MAX, actual: 0 }));

  // 2b. u64::MAX as entry_count with no entry payload -> fails cleanly without panicking or allocating.
  let mut max_entry_count = Vec::new();
  max_entry_count.push(0x00); // evicted_count = 0
  max_entry_count.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  max_entry_count.push(0x00); // evicted_peaks len = 0
  max_entry_count.extend_from_slice(&U64_MAX_VARINT);
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&max_entry_count, limits), Err(IntegrityError::LimitExceeded { .. } | IntegrityError::Serialization(_))));

  // 2c. u64::MAX as entry.seq -> SequenceMismatch { index: 0, expected: 0, actual: u64::MAX }.
  let mut max_entry_seq = Vec::new();
  max_entry_seq.push(0x00); // evicted_count = 0
  max_entry_seq.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  max_entry_seq.push(0x00); // evicted_peaks len = 0
  max_entry_seq.push(0x01); // count = 1
  max_entry_seq.extend_from_slice(&U64_MAX_VARINT); // seq = u64::MAX
  max_entry_seq.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  max_entry_seq.extend_from_slice(payload_hash.as_bytes());
  max_entry_seq.push(0x01);
  max_entry_seq.push(b'k');
  max_entry_seq.extend_from_slice(entry_hash.as_bytes());
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&max_entry_seq, limits), Err(IntegrityError::SequenceMismatch { index: 0, expected: 0, actual: u64::MAX }));

  // 3. Invalid 10-byte overflow (65th bit set) and invalid 11-byte varints must all fail cleanly
  //    with IntegrityError::Serialization across every varint field (evicted_count, entry_count,
  //    entry.seq, entry.kind length) without panicking or allocating.
  let overflow_and_11b: &[&[u8]] = &[&OVERFLOW_10B_ALL_FF, &OVERFLOW_10B_MIN, &OVERLONG_11B_LOW, &OVERLONG_11B_HIGH];
  let seq0_k_hash = reference_entry_hash(0, &Blake3Hash::ZERO, &payload_hash, "k");

  for &bad in overflow_and_11b {
    // 3a. In evicted_count position (with trailing valid anchor + peaks=0 + count=0 so failure is not EOF).
    let mut w_evicted = Vec::new();
    w_evicted.extend_from_slice(bad);
    w_evicted.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_evicted.push(0x00);
    w_evicted.push(0x00);
    assert!(
      matches!(IntegrityLedger::from_postcard_verified_with_limits(&w_evicted, limits), Err(IntegrityError::Serialization(_))),
      "bad varint {bad:02x?} in evicted_count must fail with Serialization"
    );

    // 3b. In entry_count position.
    let mut w_count = Vec::new();
    w_count.push(0x00);
    w_count.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_count.push(0x00); // evicted_peaks len = 0
    w_count.extend_from_slice(bad);
    w_count.extend_from_slice(&[0u8; 32]);
    assert!(
      matches!(IntegrityLedger::from_postcard_verified_with_limits(&w_count, limits), Err(IntegrityError::Serialization(_))),
      "bad varint {bad:02x?} in entry_count must fail with Serialization"
    );

    // 3c. In entry.seq position.
    let mut w_seq = Vec::new();
    w_seq.push(0x00);
    w_seq.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_seq.push(0x00); // evicted_peaks len = 0
    w_seq.push(0x01); // count = 1
    w_seq.extend_from_slice(bad);
    w_seq.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_seq.extend_from_slice(payload_hash.as_bytes());
    w_seq.push(0x01);
    w_seq.push(b'k');
    w_seq.extend_from_slice(seq0_k_hash.as_bytes());
    assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&w_seq, limits), Err(IntegrityError::Serialization(_))), "bad varint {bad:02x?} in entry.seq must fail with Serialization");

    // 3d. In entry.kind length position.
    let mut w_klen = Vec::new();
    w_klen.push(0x00);
    w_klen.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_klen.push(0x00); // evicted_peaks len = 0
    w_klen.push(0x01); // count = 1
    w_klen.push(0x00); // seq = 0
    w_klen.extend_from_slice(Blake3Hash::ZERO.as_bytes());
    w_klen.extend_from_slice(payload_hash.as_bytes());
    w_klen.extend_from_slice(bad);
    w_klen.extend_from_slice(b"kind-bytes");
    w_klen.extend_from_slice(seq0_k_hash.as_bytes());
    assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&w_klen, limits), Err(IntegrityError::Serialization(_))), "bad varint {bad:02x?} in kind length must fail with Serialization");
  }

  // 4. Non-canonical 10-byte encoding of 0 ([0x80; 9, 0x00]) on otherwise cryptographically valid
  //    ledgers is rejected as non-canonical varint encoding across every varint position.
  let seq0_empty_hash = reference_entry_hash(0, &Blake3Hash::ZERO, &payload_hash, "");
  let non_canonical_wires = [
    // evicted_count = 0 (10-byte non-canonical)
    {
      let mut w = Vec::new();
      w.extend_from_slice(&NON_CANONICAL_10B_ZERO);
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.push(0x00);
      w.push(0x00);
      w
    },
    // entry_count = 0 (10-byte non-canonical)
    {
      let mut w = vec![0x00];
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.push(0x00);
      w.extend_from_slice(&NON_CANONICAL_10B_ZERO);
      w
    },
    // entry.seq = 0 (10-byte non-canonical)
    {
      let mut w = vec![0x00];
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.push(0x00);
      w.push(0x01);
      w.extend_from_slice(&NON_CANONICAL_10B_ZERO);
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.extend_from_slice(payload_hash.as_bytes());
      w.push(0x01);
      w.push(b'k');
      w.extend_from_slice(seq0_k_hash.as_bytes());
      w
    },
    // entry.kind len = 0 (10-byte non-canonical)
    {
      let mut w = vec![0x00];
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.push(0x00);
      w.push(0x01);
      w.push(0x00);
      w.extend_from_slice(Blake3Hash::ZERO.as_bytes());
      w.extend_from_slice(payload_hash.as_bytes());
      w.extend_from_slice(&NON_CANONICAL_10B_ZERO);
      w.extend_from_slice(seq0_empty_hash.as_bytes());
      w
    },
  ];
  for wire in &non_canonical_wires {
    assert!(
      matches!(IntegrityLedger::from_postcard_verified_with_limits(wire, limits), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
      "10-byte non-canonical zero must fail with non-canonical varint Serialization error"
    );
  }
}

// ---------------------------------------------------------------------------
// 4. Fast ML-DSA-65 verifier boundary, tamper, and concurrency validation
// ---------------------------------------------------------------------------

#[cfg(feature = "pqc")]
#[test]
fn mldsa65_fast_verify_boundaries_malformed_and_concurrency() {
  use cordis_integrity::{ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65Signature};

  let kp = MlDsa65Keypair::from_seed(&[0x5Au8; 32]);
  let other_kp = MlDsa65Keypair::from_seed(&[0xA5u8; 32]);
  let pk = kp.public_key().clone();

  // Exact SHAKE256 rate=136 boundary lengths (tr=64 + header=2 = 66, so ctx+msg=70 hits 136 exactly)
  let msg_lens = [0usize, 1, 69, 70, 71, 135, 136, 137, 256, 4096, 16 * 1024];
  let ctx_lens = [0usize, 1, 23, 70, 71, 255];

  for &clen in &ctx_lens {
    let ctx: Vec<u8> = (0..clen).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)).collect();
    for &mlen in &msg_lens {
      let msg: Vec<u8> = (0..mlen).map(|i| (i as u8).wrapping_mul(7).wrapping_add(1)).collect();
      let sig = kp.secret_key().sign_deterministic(&msg, &ctx).unwrap();
      assert!(pk.verify(&msg, &sig, &ctx), "valid sig must verify for ctx={clen}, msg={mlen}");
      assert!(!other_kp.public_key().verify(&msg, &sig, &ctx), "wrong key must reject");
    }
  }

  let msg = b"cordis-integrity-mldsa65-tamper-payload";
  let ctx = b"cordis:test:ctx";
  let sig = kp.secret_key().sign_deterministic(msg, ctx).unwrap();

  // Context > 255 bytes must fail
  assert!(!pk.verify(msg, &sig, &[0x11u8; 256]));

  // Flip c_tilde first and last byte
  for pos in [0usize, 47] {
    let mut bad = *sig.as_bytes();
    bad[pos] ^= 0x01;
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "flipped c_tilde[{pos}] must fail");
  }

  // Flip z bytes across all 5 polynomials
  for poly in 0..5usize {
    let mut bad = *sig.as_bytes();
    bad[48 + poly * 640 + 17] ^= 0x80;
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "flipped z poly {poly} must fail");
  }

  // Out-of-range z coefficient: ||z||_inf == GAMMA1 - BETA (t_0 = BETA = 196)
  {
    let mut bad = *sig.as_bytes();
    let beta: u32 = 196;
    bad[48] = (beta & 0xFF) as u8;
    bad[49] = ((beta >> 8) & 0xFF) as u8;
    bad[50] = (bad[50] & 0xF0) | (((beta >> 16) & 0x0F) as u8);
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "||z||_inf == GAMMA1 - BETA must fail");
  }

  // Malformed hints: end > OMEGA (55), non-monotonic ends, unsorted indices, trailing non-zero byte
  let hint_off = ML_DSA_65_SIGNATURE_LEN - 61;
  {
    let mut bad = *sig.as_bytes();
    bad[hint_off + 55] = 56;
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "hint end > OMEGA must fail");
  }
  {
    let mut bad = *sig.as_bytes();
    bad[hint_off + 55] = 2;
    bad[hint_off + 56] = 1;
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "non-monotonic hint ends must fail");
  }
  {
    let mut bad = *sig.as_bytes();
    bad[hint_off] = 10;
    bad[hint_off + 1] = 10;
    bad[hint_off + 55] = 2;
    for slot in &mut bad[hint_off + 56..hint_off + 61] {
      *slot = 2;
    }
    for slot in &mut bad[hint_off + 2..hint_off + 55] {
      *slot = 0;
    }
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "duplicate hint index must fail");
  }
  {
    let mut bad = *sig.as_bytes();
    bad[hint_off + 54] = 1;
    for slot in &mut bad[hint_off + 55..hint_off + 61] {
      *slot = 0;
    }
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx), "non-zero trailing hint byte must fail");
  }

  // Concurrent cold OnceLock initialization across 4 threads
  let fresh_pk = cordis_integrity::MlDsa65PublicKey::try_from_slice(pk.as_bytes()).unwrap();
  let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4 {
    let pk_t = fresh_pk.clone();
    let sig_t = sig.clone();
    let b = std::sync::Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      b.wait();
      assert!(pk_t.verify(msg, &sig_t, ctx));
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
}

// ---------------------------------------------------------------------------
// 5. Merkle empty root const & checkpoint signing_payload_with_merkle_root boundaries
// ---------------------------------------------------------------------------

#[cfg(feature = "hash")]
#[test]
fn merkle_empty_root_matches_blake3_empty() {
  assert_eq!(cordis_integrity::merkle_empty_root(), blake3_hash(&[]));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn checkpoint_signing_payload_with_merkle_root_boundaries() {
  use cordis_integrity::LedgerCheckpoint;

  let head = blake3_hash(b"head");
  let root = blake3_hash(b"root");
  let key_id = blake3_hash(b"kid");
  for len in [0usize, 1, 63, 64, 65, 255, 256, 257] {
    let origin = deterministic_ascii_kind(len);
    let actual = LedgerCheckpoint::signing_payload_with_merkle_root(1, &origin, 42, &head, &root, &key_id);
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:integrity:ledger-checkpoint:v1\0")
      .update(&1u16.to_le_bytes())
      .update(&42u64.to_le_bytes())
      .update(head.as_bytes())
      .update(root.as_bytes())
      .update(key_id.as_bytes())
      .update_len_prefixed(origin.as_bytes());
    assert_eq!(actual, h.finalize(), "signing_payload_with_merkle_root mismatch at origin len {len}");
  }
}

#[cfg(feature = "pqc")]
#[test]
fn pqc_public_key_wrapper_macro_parity() {
  use cordis_integrity::codec::{decode_postcard, encode_postcard};
  use cordis_integrity::{IntegrityError, ML_DSA_65_PUBLIC_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlKem768Keypair, MlKem768PublicKey};

  // ML-DSA-65 public key wrapper parity
  let dsa_a = MlDsa65Keypair::from_seed(&[0x11; 32]);
  let dsa_b = MlDsa65Keypair::from_seed(&[0x22; 32]);
  let dsa_pk = dsa_a.public_key();
  assert_eq!(dsa_pk.to_bytes(), *dsa_pk.as_bytes());
  assert_eq!(dsa_pk.key_id(), blake3_hash(dsa_pk.as_bytes()));
  assert_eq!(format!("{dsa_pk:?}"), format!("MlDsa65PublicKey {{ key_id: {:?} }}", dsa_pk.key_id()));
  assert_eq!(dsa_pk.clone(), *dsa_pk);
  let dsa_parsed = MlDsa65PublicKey::try_from_slice(dsa_pk.as_bytes()).unwrap();
  assert_eq!(dsa_parsed, *dsa_pk);
  assert_ne!(dsa_parsed, *dsa_b.public_key());
  assert_eq!(decode_postcard::<MlDsa65PublicKey>(&encode_postcard(dsa_pk).unwrap()).unwrap(), *dsa_pk);
  assert_eq!(serde_json::from_str::<MlDsa65PublicKey>(&serde_json::to_string(dsa_pk).unwrap()).unwrap(), *dsa_pk);
  assert_eq!(MlDsa65PublicKey::try_from_slice(&[0u8; 8]), Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 public key", expected: ML_DSA_65_PUBLIC_KEY_LEN, actual: 8 }));

  // Lazy OnceLock verification cache works across cold parse, warm reuse, and cloned handle
  let sig = dsa_a.secret_key().sign_deterministic(b"wrapper-msg", b"wrapper-ctx").unwrap();
  let dsa_clone = dsa_parsed.clone();
  assert!(dsa_parsed.verify(b"wrapper-msg", &sig, b"wrapper-ctx"));
  assert!(dsa_parsed.verify_strict(b"wrapper-msg", &sig, b"wrapper-ctx").is_ok());
  assert!(dsa_clone.verify_strict(b"wrapper-msg", &sig, b"wrapper-ctx").is_ok());
  assert!(!dsa_clone.verify(b"tampered", &sig, b"wrapper-ctx"));

  // ML-KEM-768 public key wrapper parity
  let kem_a = MlKem768Keypair::from_seed(&[0x33; 32], &[0x44; 32]);
  let kem_b = MlKem768Keypair::from_seed(&[0x55; 32], &[0x66; 32]);
  let kem_pk = kem_a.public_key();
  assert_eq!(kem_pk.to_bytes(), *kem_pk.as_bytes());
  assert_eq!(kem_pk.key_id(), blake3_hash(kem_pk.as_bytes()));
  assert_eq!(format!("{kem_pk:?}"), format!("MlKem768PublicKey {{ key_id: {:?} }}", kem_pk.key_id()));
  assert_eq!(kem_pk.clone(), *kem_pk);
  let kem_parsed = MlKem768PublicKey::try_from_slice(kem_pk.as_bytes()).unwrap();
  assert_eq!(kem_parsed, *kem_pk);
  assert_ne!(kem_parsed, *kem_b.public_key());
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(kem_pk).unwrap()).unwrap(), *kem_pk);
  assert_eq!(serde_json::from_str::<MlKem768PublicKey>(&serde_json::to_string(kem_pk).unwrap()).unwrap(), *kem_pk);
  assert_eq!(MlKem768PublicKey::try_from_slice(&[0u8; 8]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: 8 }));
  assert!(matches!(MlKem768PublicKey::try_from_slice(&[0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN]), Err(IntegrityError::InvalidKey(_))));
}
