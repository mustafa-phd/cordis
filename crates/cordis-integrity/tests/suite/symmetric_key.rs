use cordis_integrity::{IntegrityError, SYMMETRIC_KEY_LEN, SymmetricKey, SymmetricKeyRing, blake3_hash};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}

#[test]
fn symmetric_key_zeroize_redacted_debug_and_constant_time_eq() {
  assert_zeroize_on_drop::<SymmetricKey>();

  let raw = [0x42u8; SYMMETRIC_KEY_LEN];
  let mut key = SymmetricKey::from_bytes(raw);
  assert_eq!(key.as_bytes(), &raw);
  assert_eq!(key.as_ref(), &key);

  // Redacted Debug never leaks raw key bytes.
  let dbg = format!("{key:?}");
  assert_eq!(dbg, "SymmetricKey(\"[REDACTED]\")");
  assert!(!dbg.contains("42") && !dbg.contains("66"));

  // Constant-time equality.
  let same = SymmetricKey::from_bytes(raw);
  let mut diff_bytes = raw;
  diff_bytes[SYMMETRIC_KEY_LEN - 1] ^= 0x01;
  let diff = SymmetricKey::from_bytes(diff_bytes);
  assert_eq!(key, same);
  assert_ne!(key, diff);

  // Zeroize wipes underlying bytes to zero.
  key.zeroize();
  assert_eq!(key.as_bytes(), &[0u8; SYMMETRIC_KEY_LEN]);
}

#[test]
fn symmetric_key_constructors_and_keyed_hash() {
  let derived = SymmetricKey::from_secret(b"cordis-cookie-secret-v1");
  assert_eq!(derived.as_bytes(), blake3_hash(b"cordis-cookie-secret-v1").as_bytes());

  let parsed = SymmetricKey::try_from_slice(derived.as_bytes()).unwrap();
  assert_eq!(parsed, derived);

  assert_eq!(SymmetricKey::try_from_slice(&[0u8; 31]), Err(IntegrityError::InvalidLength { kind: "symmetric key", expected: 32, actual: 31 }));
  assert_eq!(SymmetricKey::try_from_slice(&[0u8; 33]), Err(IntegrityError::InvalidLength { kind: "symmetric key", expected: 32, actual: 33 }));

  let tag = derived.keyed_hash(b"payload-bytes");
  let mut streaming = derived.keyed_hasher();
  streaming.update(b"payload-").update(b"bytes");
  assert_eq!(tag, streaming.finalize());

  let other = SymmetricKey::from_secret(b"cordis-cookie-secret-v2");
  assert_ne!(tag, other.keyed_hash(b"payload-bytes"));
}

#[test]
fn symmetric_key_ring_rotation_verify_and_redacted_debug() {
  let k_new = SymmetricKey::from_secret(b"key-v3");
  let k_old_1 = SymmetricKey::from_secret(b"key-v2");
  let k_old_2 = SymmetricKey::from_secret(b"key-v1");
  let k_unknown = SymmetricKey::from_secret(b"key-unknown");

  let ring = SymmetricKeyRing::new(k_new.clone()).with_fallback(k_old_1.clone()).with_fallbacks([k_old_2.clone()]);
  assert_eq!(ring.primary(), &k_new);
  assert_eq!(ring.as_ref(), &k_new);
  assert_eq!(ring.fallbacks(), &[k_old_1.clone(), k_old_2.clone()]);
  assert_eq!(ring.iter().collect::<Vec<_>>(), vec![&k_new, &k_old_1, &k_old_2]);

  // From<SymmetricKey> creates a single-key ring.
  let single = SymmetricKeyRing::from(k_new.clone());
  assert_eq!(single.primary(), &k_new);
  assert!(single.fallbacks().is_empty());

  // Debug output redacts key material and reports fallback count.
  let dbg = format!("{ring:?}");
  assert_eq!(dbg, "SymmetricKeyRing { primary: SymmetricKey(\"[REDACTED]\"), fallbacks: 2 }");

  // verify_with distinguishes primary (Some(false)), fallback/rotated (Some(true)), and unmatched (None).
  let tag_new = k_new.keyed_hash(b"session=abc");
  let tag_old_1 = k_old_1.keyed_hash(b"session=abc");
  let tag_old_2 = k_old_2.keyed_hash(b"session=abc");
  let tag_unknown = k_unknown.keyed_hash(b"session=abc");

  assert_eq!(ring.verify_with(|k| k.keyed_hash(b"session=abc") == tag_new), Some(false));
  assert_eq!(ring.verify_with(|k| k.keyed_hash(b"session=abc") == tag_old_1), Some(true));
  assert_eq!(ring.verify_with(|k| k.keyed_hash(b"session=abc") == tag_old_2), Some(true));
  assert_eq!(ring.verify_with(|k| k.keyed_hash(b"session=abc") == tag_unknown), None);
}
