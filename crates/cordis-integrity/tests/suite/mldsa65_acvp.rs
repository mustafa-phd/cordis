use cordis_integrity::codec::decode_hex_bytes;
use cordis_integrity::{IntegrityError, ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_SEED_LEN, ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::Deserialize;

const FIXTURE_JSON: &str = include_str!("../fixtures/mldsa65_acvp_sigver.json");
const KEYGEN_FIXTURE_JSON: &str = include_str!("../fixtures/mldsa65_acvp_keygen.json");
const SIGGEN_FIXTURE_JSON: &str = include_str!("../fixtures/mldsa65_acvp_siggen.json");
const C_TILDE_LEN: usize = 48;
const Z_POLY_BYTES: usize = 640;
const K: usize = 6;
const L: usize = 5;
const OMEGA: usize = 55;
const HINT_OFFSET: usize = C_TILDE_LEN + L * Z_POLY_BYTES;
const GAMMA1: u32 = 1 << 19;
const BETA: u32 = 49 * 4;

#[derive(Deserialize)]
struct AcvpFixture {
  algorithm: String,
  mode: String,
  revision: String,
  parameter_set: String,
  signature_interface: String,
  pre_hash: String,
  vectors: Vec<AcvpVector>,
}

#[derive(Deserialize)]
struct AcvpVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  reason: String,
  expected: bool,
  pk: String,
  message: String,
  context: String,
  signature: String,
}

fn load_fixture() -> AcvpFixture {
  let fixture: AcvpFixture = serde_json::from_str(FIXTURE_JSON).expect("valid ML-DSA-65 ACVP JSON fixture");
  assert_eq!(fixture.algorithm, "ML-DSA");
  assert_eq!(fixture.mode, "sigVer");
  assert_eq!(fixture.revision, "FIPS204");
  assert_eq!(fixture.parameter_set, "ML-DSA-65");
  assert_eq!(fixture.signature_interface, "external");
  assert_eq!(fixture.pre_hash, "pure");
  assert!(!fixture.vectors.is_empty());
  fixture
}

fn decode_vector(vec: &AcvpVector) -> (MlDsa65PublicKey, ml_dsa_65::PublicKey, Vec<u8>, Vec<u8>, MlDsa65Signature) {
  let pk_bytes = decode_hex_bytes(&vec.pk).expect("valid pk hex");
  let msg = decode_hex_bytes(&vec.message).expect("valid message hex");
  let ctx = decode_hex_bytes(&vec.context).expect("valid context hex");
  let sig_bytes = decode_hex_bytes(&vec.signature).expect("valid signature hex");

  let pk = MlDsa65PublicKey::try_from_slice(&pk_bytes).expect("valid ML-DSA-65 public key");
  let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes.try_into().expect("exact ML-DSA-65 pk length");
  let ref_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).expect("valid fips204 ML-DSA-65 public key");
  let sig = MlDsa65Signature::try_from_slice(&sig_bytes).expect("valid ML-DSA-65 signature length");
  (pk, ref_pk, msg, ctx, sig)
}

fn pack_z_coeff(sig: &mut [u8; ML_DSA_65_SIGNATURE_LEN], poly: usize, coeff_idx: usize, t: u32) {
  assert!(poly < L && coeff_idx < 256 && t < (1 << 20));
  let base = C_TILDE_LEN + poly * Z_POLY_BYTES + (coeff_idx / 2) * 5;
  if coeff_idx.is_multiple_of(2) {
    sig[base] = (t & 0xFF) as u8;
    sig[base + 1] = ((t >> 8) & 0xFF) as u8;
    sig[base + 2] = (sig[base + 2] & 0xF0) | (((t >> 16) & 0x0F) as u8);
  } else {
    sig[base + 2] = (sig[base + 2] & 0x0F) | (((t & 0x0F) << 4) as u8);
    sig[base + 3] = ((t >> 4) & 0xFF) as u8;
    sig[base + 4] = ((t >> 12) & 0xFF) as u8;
  }
}

fn assert_rejects_and_matches_ref(pk: &MlDsa65PublicKey, ref_pk: &ml_dsa_65::PublicKey, msg: &[u8], sig_bytes: [u8; ML_DSA_65_SIGNATURE_LEN], ctx: &[u8], label: &str) {
  let sig = MlDsa65Signature::from_bytes(sig_bytes);
  assert!(!pk.verify(msg, &sig, ctx), "{label}: cordis verify must reject");
  assert_eq!(pk.verify_strict(msg, &sig, ctx), Err(IntegrityError::VerificationFailed), "{label}: cordis verify_strict must return VerificationFailed");
  assert!(!ref_pk.verify(msg, &sig_bytes, ctx), "{label}: fips204 reference verify must also reject");
}

#[test]
fn mldsa65_acvp_sigver_vectors_and_fips204_crosscheck() {
  let fixture = load_fixture();
  let mut saw_valid_empty_ctx = false;
  let mut saw_valid_non_empty_ctx = false;
  let mut saw_invalid = 0usize;

  for v in &fixture.vectors {
    let (pk, ref_pk, msg, ctx, sig) = decode_vector(v);
    let actual = pk.verify(&msg, &sig, &ctx);
    let ref_actual = ref_pk.verify(&msg, sig.as_bytes(), &ctx);

    assert_eq!(actual, v.expected, "vector {} (source={}, tg={}, tc={}, reason={}): cordis verify mismatch", v.id, v.source, v.tg_id, v.tc_id, v.reason);
    assert_eq!(ref_actual, v.expected, "vector {} (source={}, tg={}, tc={}, reason={}): fips204 verify mismatch", v.id, v.source, v.tg_id, v.tc_id, v.reason);

    let strict = pk.verify_strict(&msg, &sig, &ctx);
    if v.expected {
      assert_eq!(strict, Ok(()), "vector {}: verify_strict must succeed", v.id);
      if ctx.is_empty() {
        saw_valid_empty_ctx = true;
      } else {
        saw_valid_non_empty_ctx = true;
      }
    } else {
      assert_eq!(strict, Err(IntegrityError::VerificationFailed), "vector {}: verify_strict must return VerificationFailed", v.id);
      saw_invalid += 1;
    }
  }

  assert!(saw_valid_empty_ctx, "fixture must contain at least one valid empty-context vector");
  assert!(saw_valid_non_empty_ctx, "fixture must contain at least one valid non-empty-context vector");
  assert!(saw_invalid >= 6, "fixture must contain negative vectors for all rejection categories");
}

#[test]
fn mldsa65_z_norm_exact_boundaries() {
  let fixture = load_fixture();
  let base_vec = fixture.vectors.iter().find(|v| v.expected && !v.context.is_empty()).expect("valid base ACVP vector");
  let (pk, ref_pk, msg, ctx, base_sig) = decode_vector(base_vec);
  assert!(pk.verify(&msg, &base_sig, &ctx));
  assert!(ref_pk.verify(&msg, base_sig.as_bytes(), &ctx));

  // FIPS 204 ML-DSA-65 requires ||z||_inf < GAMMA1 - BETA, where z = GAMMA1 - t.
  // Valid encoded range is t in [BETA + 1, 2 * GAMMA1 - BETA - 1].
  // Out-of-range boundary values are t = BETA (z = GAMMA1 - BETA) and t = 2 * GAMMA1 - BETA (z = -(GAMMA1 - BETA)).
  let boundary_values = [
    (0u32, "t=0 (max positive out-of-range)"),
    (BETA, "t=BETA (exact lower rejected boundary)"),
    (BETA + 1, "t=BETA+1 (exact lower accepted boundary)"),
    (2 * GAMMA1 - BETA - 1, "t=2*GAMMA1-BETA-1 (exact upper accepted boundary)"),
    (2 * GAMMA1 - BETA, "t=2*GAMMA1-BETA (exact upper rejected boundary)"),
    ((1 << 20) - 1, "t=2^20-1 (max negative out-of-range)"),
  ];

  for (poly, coeff_idx) in [(0usize, 0usize), (0, 1), (L - 1, 254), (L - 1, 255)] {
    for (t, desc) in boundary_values {
      let mut mutated = *base_sig.as_bytes();
      pack_z_coeff(&mut mutated, poly, coeff_idx, t);
      assert_ne!(mutated, *base_sig.as_bytes(), "mutation must modify signature bytes");
      let label = format!("poly={poly}, coeff={coeff_idx}, {desc}");
      assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, mutated, &ctx, &label);
    }
  }
}

#[test]
fn mldsa65_hint_weight_and_encoding_boundaries() {
  let fixture = load_fixture();
  let base_vec = fixture.vectors.iter().find(|v| v.expected && !v.context.is_empty()).expect("valid base ACVP vector");
  let (pk, ref_pk, msg, ctx, base_sig) = decode_vector(base_vec);
  assert!(pk.verify(&msg, &base_sig, &ctx));

  // 1. Exact maximum hint weight OMEGA = 55 with strictly increasing indices per polynomial.
  let mut weight_55 = *base_sig.as_bytes();
  let hint = &mut weight_55[HINT_OFFSET..];
  for (i, slot) in hint[..OMEGA].iter_mut().enumerate() {
    *slot = i as u8;
  }
  hint[OMEGA..OMEGA + K].copy_from_slice(&[10, 20, 30, 40, 50, OMEGA as u8]);
  assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, weight_55, &ctx, "hint weight OMEGA=55 (valid structure, mismatched commitment)");

  // 2. Excess hint weight OMEGA + 1 = 56 in final polynomial and first polynomial.
  for (poly_idx, val) in [(K - 1, (OMEGA + 1) as u8), (0, (OMEGA + 1) as u8), (K - 1, 255u8)] {
    let mut excess = *base_sig.as_bytes();
    excess[HINT_OFFSET + OMEGA + poly_idx] = val;
    assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, excess, &ctx, &format!("excess hint count poly={poly_idx} end={val}"));
  }

  // 3. Duplicate hint indices within a polynomial (first polynomial and last polynomial).
  let mut dup_first = *base_sig.as_bytes();
  dup_first[HINT_OFFSET..].fill(0);
  dup_first[HINT_OFFSET] = 17;
  dup_first[HINT_OFFSET + 1] = 17;
  dup_first[HINT_OFFSET + OMEGA..HINT_OFFSET + OMEGA + K].fill(2);
  assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, dup_first, &ctx, "duplicate hint indices in poly 0");

  let mut dup_last = *base_sig.as_bytes();
  dup_last[HINT_OFFSET..].fill(0);
  dup_last[HINT_OFFSET] = 42;
  dup_last[HINT_OFFSET + 1] = 42;
  dup_last[HINT_OFFSET + OMEGA + K - 1] = 2;
  assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, dup_last, &ctx, "duplicate hint indices in poly 5");

  // 4. Descending hint indices within a polynomial.
  let mut descending = *base_sig.as_bytes();
  descending[HINT_OFFSET..].fill(0);
  descending[HINT_OFFSET] = 25;
  descending[HINT_OFFSET + 1] = 24;
  descending[HINT_OFFSET + OMEGA..HINT_OFFSET + OMEGA + K].fill(2);
  assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, descending, &ctx, "descending hint indices");

  // 5. Decreasing section end counters across polynomials.
  let mut dec_ends = *base_sig.as_bytes();
  dec_ends[HINT_OFFSET..].fill(0);
  dec_ends[HINT_OFFSET] = 1;
  dec_ends[HINT_OFFSET + 1] = 2;
  dec_ends[HINT_OFFSET + 2] = 3;
  dec_ends[HINT_OFFSET + OMEGA..HINT_OFFSET + OMEGA + K].copy_from_slice(&[3, 2, 2, 2, 2, 2]);
  assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, dec_ends, &ctx, "decreasing hint end counters");

  // 6. Non-zero trailing padding bytes in [prev..OMEGA).
  for pad_offset in [0usize, 1, OMEGA - 1] {
    let mut nz_pad = *base_sig.as_bytes();
    nz_pad[HINT_OFFSET..].fill(0);
    nz_pad[HINT_OFFSET + pad_offset] = 1;
    assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, nz_pad, &ctx, &format!("non-zero trailing hint byte at offset {pad_offset}"));
  }
}

#[test]
fn mldsa65_context_length_boundaries() {
  let fixture = load_fixture();
  let empty_ctx_vec = fixture.vectors.iter().find(|v| v.expected && v.context.is_empty()).expect("valid empty-context ACVP vector");
  let max_ctx_vec = fixture.vectors.iter().find(|v| v.expected && v.context.len() == ML_DSA_65_MAX_CONTEXT_LEN * 2).expect("valid 255-byte-context ACVP vector");

  let (empty_pk, empty_ref_pk, empty_msg, empty_ctx, empty_sig) = decode_vector(empty_ctx_vec);
  assert!(empty_ctx.is_empty());
  assert!(empty_pk.verify(&empty_msg, &empty_sig, &empty_ctx));
  assert_eq!(empty_pk.verify_strict(&empty_msg, &empty_sig, &empty_ctx), Ok(()));
  assert!(empty_ref_pk.verify(&empty_msg, empty_sig.as_bytes(), &empty_ctx));
  assert_rejects_and_matches_ref(&empty_pk, &empty_ref_pk, &empty_msg, *empty_sig.as_bytes(), &[0x00], "wrong non-empty context on empty-context sig");

  let (max_pk, max_ref_pk, max_msg, max_ctx, max_sig) = decode_vector(max_ctx_vec);
  assert_eq!(max_ctx.len(), ML_DSA_65_MAX_CONTEXT_LEN);
  assert!(max_pk.verify(&max_msg, &max_sig, &max_ctx));
  assert_eq!(max_pk.verify_strict(&max_msg, &max_sig, &max_ctx), Ok(()));
  assert!(max_ref_pk.verify(&max_msg, max_sig.as_bytes(), &max_ctx));

  let mut tampered_max_ctx = max_ctx.clone();
  tampered_max_ctx[ML_DSA_65_MAX_CONTEXT_LEN - 1] ^= 0x01;
  assert_rejects_and_matches_ref(&max_pk, &max_ref_pk, &max_msg, *max_sig.as_bytes(), &tampered_max_ctx, "tampered 255-byte context");

  for oversized_len in [ML_DSA_65_MAX_CONTEXT_LEN + 1, ML_DSA_65_MAX_CONTEXT_LEN + 2, 512] {
    let oversized_ctx = vec![0xA5u8; oversized_len];
    assert!(!max_pk.verify(&max_msg, &max_sig, &oversized_ctx), "verify must reject context len {oversized_len}");
    assert_eq!(
      max_pk.verify_strict(&max_msg, &max_sig, &oversized_ctx),
      Err(IntegrityError::ContextTooLong { actual: oversized_len }),
      "verify_strict must return ContextTooLong for len {oversized_len}"
    );
    assert!(!max_ref_pk.verify(&max_msg, max_sig.as_bytes(), &oversized_ctx), "fips204 verify must reject context len {oversized_len}");
  }
}

#[derive(Deserialize)]
struct KeyGenFixture {
  algorithm: String,
  mode: String,
  revision: String,
  parameter_set: String,
  vectors: Vec<KeyGenVector>,
}

#[derive(Deserialize)]
struct KeyGenVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  seed: String,
  pk: String,
  sk: String,
}

#[derive(Deserialize)]
struct SigGenFixture {
  algorithm: String,
  mode: String,
  revision: String,
  parameter_set: String,
  signature_interface: String,
  pre_hash: String,
  deterministic: bool,
  vectors: Vec<SigGenVector>,
}

#[derive(Deserialize)]
struct SigGenVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  sk: String,
  message: String,
  context: String,
  signature: String,
}

#[test]
fn mldsa65_acvp_keygen_vectors_and_fips204_crosscheck() {
  let fixture: KeyGenFixture = serde_json::from_str(KEYGEN_FIXTURE_JSON).expect("valid ML-DSA-65 keyGen ACVP JSON");
  assert_eq!((fixture.algorithm.as_str(), fixture.mode.as_str(), fixture.revision.as_str(), fixture.parameter_set.as_str()), ("ML-DSA", "keyGen", "FIPS204", "ML-DSA-65"));
  assert!(!fixture.vectors.is_empty());

  for v in &fixture.vectors {
    let seed: [u8; ML_DSA_65_SEED_LEN] = decode_hex_bytes(&v.seed).expect("seed hex").try_into().expect("32-byte seed");
    let expected_pk = decode_hex_bytes(&v.pk).expect("pk hex");
    let expected_sk = decode_hex_bytes(&v.sk).expect("sk hex");

    let kp = MlDsa65Keypair::from_seed(&seed);
    let actual_sk = kp.secret_key().try_to_bytes().expect("sk bytes");
    assert_eq!(kp.public_key().as_bytes().as_slice(), expected_pk.as_slice(), "vector {} (source={}, tg={}, tc={}): pk mismatch", v.id, v.source, v.tg_id, v.tc_id);
    assert_eq!(actual_sk.as_slice(), expected_sk.as_slice(), "vector {} (source={}, tg={}, tc={}): sk mismatch", v.id, v.source, v.tg_id, v.tc_id);

    let (ref_pk, ref_sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    assert_eq!(ref_pk.into_bytes().as_slice(), expected_pk.as_slice(), "vector {}: fips204 pk mismatch", v.id);
    assert_eq!(ref_sk.into_bytes().as_slice(), expected_sk.as_slice(), "vector {}: fips204 sk mismatch", v.id);
  }
}

#[test]
fn mldsa65_acvp_siggen_deterministic_vectors_and_fips204_crosscheck() {
  let fixture: SigGenFixture = serde_json::from_str(SIGGEN_FIXTURE_JSON).expect("valid ML-DSA-65 sigGen ACVP JSON");
  assert_eq!(
    (
      fixture.algorithm.as_str(),
      fixture.mode.as_str(),
      fixture.revision.as_str(),
      fixture.parameter_set.as_str(),
      fixture.signature_interface.as_str(),
      fixture.pre_hash.as_str(),
      fixture.deterministic
    ),
    ("ML-DSA", "sigGen", "FIPS204", "ML-DSA-65", "external", "pure", true)
  );
  assert!(!fixture.vectors.is_empty());

  let (mut saw_empty_ctx, mut saw_max_ctx) = (false, false);
  for v in &fixture.vectors {
    let sk_bytes = decode_hex_bytes(&v.sk).expect("sk hex");
    let msg = decode_hex_bytes(&v.message).expect("message hex");
    let ctx = decode_hex_bytes(&v.context).expect("context hex");
    let expected_sig = decode_hex_bytes(&v.signature).expect("signature hex");
    saw_empty_ctx |= ctx.is_empty();
    saw_max_ctx |= ctx.len() == ML_DSA_65_MAX_CONTEXT_LEN;

    let sk = MlDsa65SecretKey::try_from_slice(&sk_bytes).expect("valid ML-DSA-65 sk");
    let sig = sk.sign_deterministic(&msg, &ctx).expect("deterministic sign");
    assert_eq!(sig.as_bytes().as_slice(), expected_sig.as_slice(), "vector {} (source={}, tg={}, tc={}): sig mismatch", v.id, v.source, v.tg_id, v.tc_id);
    assert_eq!(sk.public_key().verify_strict(&msg, &sig, &ctx), Ok(()), "vector {}: generated sig must verify", v.id);

    let ref_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes.try_into().expect("sk len")).expect("valid fips204 sk");
    let ref_sig = ref_sk.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], &msg, &ctx).expect("fips204 deterministic sign");
    assert_eq!(ref_sig.as_slice(), expected_sig.as_slice(), "vector {}: fips204 sig mismatch", v.id);
  }
  assert!(saw_empty_ctx, "sigGen fixture must include an empty-context vector");
  assert!(saw_max_ctx, "sigGen fixture must include a 255-byte-context vector");
}

#[test]
fn mldsa65_acvp_siggen_hedged_vectors_and_fips204_crosscheck() {
  let fixture: SigGenFixture = serde_json::from_str(SIGGEN_FIXTURE_JSON).expect("valid ML-DSA-65 sigGen ACVP JSON");
  assert!(!fixture.vectors.is_empty());

  // Non-zero 32-byte hedged randomness vectors (FIPS 204 Algorithm 2 / 7 hedged signing with rnd != 0^32).
  let hedged_rnds: [[u8; ML_DSA_65_SEED_LEN]; 3] = [
    [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21],
    [0xFF; ML_DSA_65_SEED_LEN],
    [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F],
  ];

  for (idx, v) in fixture.vectors.iter().enumerate() {
    let sk_bytes = decode_hex_bytes(&v.sk).expect("sk hex");
    let msg = decode_hex_bytes(&v.message).expect("message hex");
    let ctx = decode_hex_bytes(&v.context).expect("context hex");
    let det_sig = decode_hex_bytes(&v.signature).expect("deterministic signature hex");

    let sk = MlDsa65SecretKey::try_from_slice(&sk_bytes).expect("valid ML-DSA-65 sk");
    let pk = sk.public_key();
    let ref_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes.try_into().expect("sk len")).expect("valid fips204 sk");
    let ref_pk = ref_sk.get_public_key();

    let rnd = &hedged_rnds[idx % hedged_rnds.len()];
    let hedged_raw = ref_sk.try_sign_with_seed(rnd, &msg, &ctx).expect("fips204 hedged sign");
    let hedged_raw_repeat = ref_sk.try_sign_with_seed(rnd, &msg, &ctx).expect("fips204 hedged sign repeat");
    assert_eq!(hedged_raw, hedged_raw_repeat, "vector {}: hedged signing must be reproducible for fixed rnd", v.id);
    assert_ne!(hedged_raw.as_slice(), det_sig.as_slice(), "vector {}: hedged signature must differ from deterministic signature", v.id);

    let hedged_sig = MlDsa65Signature::from_bytes(hedged_raw);
    assert!(pk.verify(&msg, &hedged_sig, &ctx), "vector {}: cordis verify must accept hedged sig", v.id);
    assert_eq!(pk.verify_strict(&msg, &hedged_sig, &ctx), Ok(()), "vector {}: cordis verify_strict must accept hedged sig", v.id);
    assert!(ref_pk.verify(&msg, &hedged_raw, &ctx), "vector {}: fips204 verify must accept hedged sig", v.id);

    // Flipping a bit in message or signature must be rejected by both verifiers.
    let mut bad_sig = hedged_raw;
    bad_sig[0] ^= 0x01;
    assert_rejects_and_matches_ref(&pk, &ref_pk, &msg, bad_sig, &ctx, &format!("hedged vector {} tampered c_tilde", v.id));

    #[cfg(not(target_arch = "wasm32"))]
    {
      let os_hedged_1 = sk.sign(&msg, &ctx).expect("OS-RNG hedged sign 1");
      let os_hedged_2 = sk.sign(&msg, &ctx).expect("OS-RNG hedged sign 2");
      assert_ne!(os_hedged_1, os_hedged_2, "vector {}: two OS-RNG hedged signatures must differ", v.id);
      assert_eq!(pk.verify_strict(&msg, &os_hedged_1, &ctx), Ok(()));
      assert_eq!(pk.verify_strict(&msg, &os_hedged_2, &ctx), Ok(()));
      assert!(ref_pk.verify(&msg, os_hedged_1.as_bytes(), &ctx));
      assert!(ref_pk.verify(&msg, os_hedged_2.as_bytes(), &ctx));
    }
  }
}
