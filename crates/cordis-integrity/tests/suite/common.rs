#[cfg(feature = "pqc")]
pub(crate) fn kp(seed: u8) -> cordis_integrity::MlDsa65Keypair {
  cordis_integrity::MlDsa65Keypair::from_seed(&[seed; 32])
}

#[cfg(feature = "ledger")]
pub(crate) fn sample_hashes(count: usize, tag: u8) -> Vec<cordis_integrity::Blake3Hash> {
  (0..count as u64).map(|i| cordis_integrity::blake3_hash(&[&[tag], &i.to_le_bytes()[..]].concat())).collect()
}

#[cfg(feature = "ledger")]
pub(crate) fn sample_ledger_entries(count: usize) -> Vec<cordis_integrity::LedgerEntry> {
  let mut ledger = cordis_integrity::IntegrityLedger::with_limits(cordis_integrity::LedgerLimits { max_entries: count.max(1), ..cordis_integrity::LedgerLimits::default() });
  (0..count as u64).map(|i| ledger.append(format!("entry-{i}"), cordis_integrity::blake3_hash(&i.to_le_bytes())).unwrap().clone()).collect()
}
