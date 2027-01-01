use cordis_integrity::codec::decode_hex_bytes;
use cordis_integrity::{ML_KEM_768_SEED_LEN, MlKem768Ciphertext, MlKem768Keypair, MlKem768PublicKey, MlKem768SecretKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use serde::Deserialize;

const KEYGEN_FIXTURE_JSON: &str = include_str!("../fixtures/mlkem768_acvp_keygen.json");
const ENCAP_DECAP_FIXTURE_JSON: &str = include_str!("../fixtures/mlkem768_acvp_encapdecap.json");
const SESSION_KEY_KDF_CTX: &str = "cordis-integrity 2026-12 ML-KEM-768 session key";

#[derive(Deserialize)]
struct KemKeyGenFixture {
  algorithm: String,
  mode: String,
  revision: String,
  parameter_set: String,
  vectors: Vec<KemKeyGenVector>,
}

#[derive(Deserialize)]
struct KemKeyGenVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  d: String,
  z: String,
  ek: String,
  dk: String,
}

#[derive(Deserialize)]
struct KemEncapDecapFixture {
  algorithm: String,
  mode: String,
  revision: String,
  parameter_set: String,
  encapsulation: Vec<KemEncapVector>,
  decapsulation: Vec<KemDecapVector>,
}

#[derive(Deserialize)]
struct KemEncapVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  ek: String,
  m: String,
  c: String,
  k: String,
}

#[derive(Deserialize)]
struct KemDecapVector {
  id: String,
  source: String,
  tg_id: u32,
  tc_id: u32,
  dk: String,
  c: String,
  k: String,
  reason: String,
}

fn derive_expected_session_key(raw_k: &[u8]) -> [u8; 32] {
  *blake3::Hasher::new_derive_key(SESSION_KEY_KDF_CTX).update(raw_k).finalize().as_bytes()
}

#[test]
fn mlkem768_acvp_keygen_vectors_and_fips203_crosscheck() {
  let fixture: KemKeyGenFixture = serde_json::from_str(KEYGEN_FIXTURE_JSON).expect("valid ML-KEM-768 keyGen ACVP JSON");
  assert_eq!((fixture.algorithm.as_str(), fixture.mode.as_str(), fixture.revision.as_str(), fixture.parameter_set.as_str()), ("ML-KEM", "keyGen", "FIPS203", "ML-KEM-768"));
  assert!(!fixture.vectors.is_empty());

  for v in &fixture.vectors {
    let d: [u8; ML_KEM_768_SEED_LEN] = decode_hex_bytes(&v.d).expect("d hex").try_into().expect("32-byte d");
    let z: [u8; ML_KEM_768_SEED_LEN] = decode_hex_bytes(&v.z).expect("z hex").try_into().expect("32-byte z");
    let expected_ek = decode_hex_bytes(&v.ek).expect("ek hex");
    let expected_dk = decode_hex_bytes(&v.dk).expect("dk hex");

    let kp = MlKem768Keypair::from_seed(&d, &z);
    let actual_dk = kp.secret_key().try_to_bytes().expect("dk bytes");
    assert_eq!(kp.public_key().as_bytes().as_slice(), expected_ek.as_slice(), "vector {} (source={}, tg={}, tc={}): ek mismatch", v.id, v.source, v.tg_id, v.tc_id);
    assert_eq!(actual_dk.as_slice(), expected_dk.as_slice(), "vector {} (source={}, tg={}, tc={}): dk mismatch", v.id, v.source, v.tg_id, v.tc_id);

    let (ref_ek, ref_dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    assert_eq!(ref_ek.into_bytes().as_slice(), expected_ek.as_slice(), "vector {}: fips203 ek mismatch", v.id);
    assert_eq!(ref_dk.into_bytes().as_slice(), expected_dk.as_slice(), "vector {}: fips203 dk mismatch", v.id);
  }
}

#[test]
fn mlkem768_acvp_encap_decap_vectors_and_fips203_crosscheck() {
  let fixture: KemEncapDecapFixture = serde_json::from_str(ENCAP_DECAP_FIXTURE_JSON).expect("valid ML-KEM-768 encapDecap ACVP JSON");
  assert_eq!((fixture.algorithm.as_str(), fixture.mode.as_str(), fixture.revision.as_str(), fixture.parameter_set.as_str()), ("ML-KEM", "encapDecap", "FIPS203", "ML-KEM-768"));
  assert!(!fixture.encapsulation.is_empty());
  assert!(!fixture.decapsulation.is_empty());

  for v in &fixture.encapsulation {
    let ek_bytes = decode_hex_bytes(&v.ek).expect("ek hex");
    let m: [u8; ML_KEM_768_SEED_LEN] = decode_hex_bytes(&v.m).expect("m hex").try_into().expect("32-byte m");
    let expected_c = decode_hex_bytes(&v.c).expect("c hex");
    let expected_k = decode_hex_bytes(&v.k).expect("k hex");

    let pk = MlKem768PublicKey::try_from_slice(&ek_bytes).expect("valid ML-KEM-768 public key");
    let (ct, session_key) = pk.encapsulate_from_seed(&m);
    assert_eq!(ct.as_bytes().as_slice(), expected_c.as_slice(), "vector {} (source={}, tg={}, tc={}): ciphertext mismatch", v.id, v.source, v.tg_id, v.tc_id);
    assert_eq!(session_key.as_bytes(), &derive_expected_session_key(&expected_k), "vector {}: derived session key mismatch", v.id);

    let ref_ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes.try_into().expect("ek len")).expect("valid fips203 ek");
    let (ref_ssk, ref_ct) = ref_ek.encaps_from_seed(&m);
    assert_eq!(ref_ct.into_bytes().as_slice(), expected_c.as_slice(), "vector {}: fips203 ct mismatch", v.id);
    assert_eq!(ref_ssk.into_bytes().as_slice(), expected_k.as_slice(), "vector {}: fips203 raw k mismatch", v.id);
  }

  for v in &fixture.decapsulation {
    let dk_bytes = decode_hex_bytes(&v.dk).expect("dk hex");
    let c_bytes = decode_hex_bytes(&v.c).expect("c hex");
    let expected_k = decode_hex_bytes(&v.k).expect("k hex");

    let sk = MlKem768SecretKey::try_from_slice(&dk_bytes).expect("valid ML-KEM-768 secret key");
    let ct = MlKem768Ciphertext::try_from_slice(&c_bytes).expect("valid ML-KEM-768 ciphertext");
    let session_key = sk.decapsulate(&ct).expect("decapsulate");
    assert_eq!(
      session_key.as_bytes(),
      &derive_expected_session_key(&expected_k),
      "vector {} (source={}, tg={}, tc={}, reason={}): decapsulated session key mismatch",
      v.id,
      v.source,
      v.tg_id,
      v.tc_id,
      v.reason
    );

    let ref_dk = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes.try_into().expect("dk len")).expect("valid fips203 dk");
    let ref_ct = ml_kem_768::CipherText::try_from_bytes(c_bytes.try_into().expect("ct len")).expect("valid fips203 ct");
    let ref_ssk = ref_dk.try_decaps(&ref_ct).expect("fips203 decaps");
    assert_eq!(ref_ssk.into_bytes().as_slice(), expected_k.as_slice(), "vector {}: fips203 raw k mismatch", v.id);
  }
}
