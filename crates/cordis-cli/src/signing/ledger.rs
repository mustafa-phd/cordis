use super::envelope::{load_secret_key, load_secret_key_with_password_stdin, resolve_secret_key_source};
use super::policy::{load_trust_store_from_paths, merge_trust_stores_from_paths};
use super::{SignLedgerOutput, VerifyLedgerOutput, write_file_atomic};
use crate::cli::{SignLedgerOptions, VerifyLedgerOptions};
use crate::{MAX_LEDGER_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, ensure, read_bounded_bytes};
use cordis_integrity::{
  Blake3Hash, DEFAULT_LEDGER_ORIGIN, IntegrityLedger, KeyRoles, LedgerCheckpoint, LedgerLimits, MerkleTileStore, MlDsa65SecretKey, PosixTileStore, TrustStore, VerifyPolicy, tile_inclusion_proof,
  witness::{AddCheckpointRequest, AddCheckpointResponse, MemoryWitnessStore, PosixWitnessStore, TlogWitness, WitnessLogConfig, WitnessStateStore},
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn read_verified_ledger(path: &Path) -> Result<IntegrityLedger, String> {
  IntegrityLedger::from_postcard_verified(&read_bounded_bytes(path, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?).map_err(|e| format!("invalid ledger: {e}"))
}

fn cosign_checkpoint_with_witness<S: WitnessStateStore>(
  witness: &TlogWitness<S>, ledger: &IntegrityLedger, cp: &LedgerCheckpoint, origin: &str,
) -> Result<cordis_integrity::WitnessCosignature, String> {
  let old_size = witness.store().load_origin(origin).map_err(|e| format!("load witness state for `{}`: {e}", witness.signer_name()))?.map_or(0, |s| s.tree_size);
  ensure(old_size <= ledger.total_count(), || format!("witness `{}` already recorded tree size {old_size}, which exceeds ledger size {}", witness.signer_name(), ledger.total_count()))?;
  let proof_hashes = if old_size == 0 || old_size == ledger.total_count() {
    Vec::new()
  } else {
    ledger.merkle_consistency_proof(old_size).map_err(|e| format!("build consistency proof for witness `{}`: {e}", witness.signer_name()))?.hashes
  };
  let req = AddCheckpointRequest::new(old_size, proof_hashes, cp.clone()).map_err(|e| format!("build add-checkpoint request: {e}"))?;
  let req_body = req.format(origin).map_err(|e| format!("format C2SP add-checkpoint request: {e}"))?;
  match witness.handle_add_checkpoint(&req_body).map_err(|e| format!("witness `{}` cosign failed: {e}", witness.signer_name()))? {
    AddCheckpointResponse::Cosigned { cosignature, .. } => Ok(cosignature),
    AddCheckpointResponse::Conflict { known_size } => Err(format!("witness `{}` rejected checkpoint with conflict (known tree size: {known_size})", witness.signer_name())),
    AddCheckpointResponse::Forbidden { message } => Err(format!("witness `{}` rejected checkpoint (forbidden): {message}", witness.signer_name())),
    AddCheckpointResponse::Unprocessable { message } => Err(format!("witness `{}` rejected checkpoint (inconsistent): {message}", witness.signer_name())),
    AddCheckpointResponse::BadRequest { message } => Err(format!("witness `{}` rejected checkpoint (bad request): {message}", witness.signer_name())),
    AddCheckpointResponse::UnknownLog { origin } => Err(format!("witness `{}` rejected unknown log origin `{origin}`", witness.signer_name())),
  }
}

fn export_ledger_tiles(ledger: &IntegrityLedger, tile_dir: &Path) -> Result<(), String> {
  ensure(ledger.evicted_count() == 0, || format!("cannot export tiles from a ledger with {} evicted entries", ledger.evicted_count()))?;
  let tile_store = Arc::new(PosixTileStore::new(tile_dir).map_err(|e| format!("open tile store {}: {e}", tile_dir.display()))?);
  let mut tiled = IntegrityLedger::with_tile_store(LedgerLimits::default(), tile_store);
  let batch: Vec<(&str, Blake3Hash)> = ledger.iter().map(|e| (e.kind.as_str(), e.payload_hash)).collect();
  if !batch.is_empty() {
    tiled.append_batch(batch).map_err(|e| format!("export ledger tiles to {}: {e}", tile_dir.display()))?;
  }
  ensure(tiled.merkle_root() == ledger.merkle_root() && tiled.head() == ledger.head(), || format!("exported tile store at {} does not match ledger root/head", tile_dir.display()))
}

fn verify_ledger_tiles(ledger: &mut IntegrityLedger, tile_dir: &Path, cp: Option<&LedgerCheckpoint>) -> Result<(), String> {
  let tile_store = Arc::new(PosixTileStore::new(tile_dir).map_err(|e| format!("open tile store {}: {e}", tile_dir.display()))?);
  ledger.attach_tile_store(Arc::clone(&tile_store) as Arc<dyn MerkleTileStore>).map_err(|e| format!("verify tile store root failed: {e}"))?;
  let total = ledger.total_count();
  let mut checked_data_tiles = std::collections::HashSet::<u64>::new();
  for entry in ledger.iter() {
    let tile_idx = entry.seq >> 8;
    if checked_data_tiles.insert(tile_idx) {
      let tile_start = tile_idx << 8;
      let width = (total - tile_start).min(256) as usize;
      let tile_entries =
        tile_store.read_data_tile(tile_idx, width).map_err(|e| format!("read data tile {tile_idx}: {e}"))?.ok_or_else(|| format!("missing data tile {tile_idx} in {}", tile_dir.display()))?;
      ensure(tile_entries.len() == width, || format!("data tile {tile_idx} width mismatch: expected {width}, got {}", tile_entries.len()))?;
      for (off, tile_entry) in tile_entries.iter().enumerate() {
        let seq = tile_start + off as u64;
        if let Some(expected) = ledger.get(seq) {
          ensure(tile_entry == expected, || format!("data tile {tile_idx} entry mismatch at seq {seq}"))?;
        }
      }
    }
    let proof = tile_inclusion_proof(&*tile_store, total, entry.seq).map_err(|e| format!("tile inclusion proof failed at seq {}: {e}", entry.seq))?;
    if let Some(checkpoint) = cp {
      checkpoint.verify_inclusion(&proof, &entry.entry_hash).map_err(|e| format!("checkpoint tile inclusion verification failed at seq {}: {e}", entry.seq))?;
    } else {
      proof.verify_inclusion(&entry.entry_hash, &ledger.merkle_root()).map_err(|e| format!("tile inclusion verification failed at seq {}: {e}", entry.seq))?;
    }
  }
  Ok(())
}

fn sign_and_write_ledger_checkpoint(
  ledger_path: &Path, sk: &MlDsa65SecretKey, origin: &str, out_path: Option<&Path>, tile_dir: Option<PathBuf>, decorate: impl FnOnce(&IntegrityLedger, &mut LedgerCheckpoint) -> Result<(), String>,
) -> Result<SignLedgerOutput, String> {
  let ledger = read_verified_ledger(ledger_path)?;
  let mut cp = ledger.sign_checkpoint_for_origin(sk, origin).map_err(|e| format!("sign checkpoint: {e}"))?;
  decorate(&ledger, &mut cp)?;
  if let Some(ref td) = tile_dir {
    export_ledger_tiles(&ledger, td)?;
  }
  let sp = out_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
  write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
  let witness_count = cp.cosignatures().len();
  Ok(SignLedgerOutput {
    ledger_path: ledger_path.to_path_buf(),
    signature_path: sp,
    origin: cp.origin,
    entry_count: cp.entry_count,
    head_hash: cp.head_hash,
    signer_key_id: cp.key_id,
    witness_count,
    tile_dir,
  })
}

fn cosign_with_witness_store<S: WitnessStateStore>(
  wsk: MlDsa65SecretKey, w_name: String, log_cfg: WitnessLogConfig, store: S, ledger: &IntegrityLedger, base_cp: &LedgerCheckpoint, origin: &str,
) -> Result<cordis_integrity::WitnessCosignature, String> {
  let witness = TlogWitness::from_logs(wsk, w_name, [log_cfg], store).map_err(|e| format!("init witness: {e}"))?;
  cosign_checkpoint_with_witness(&witness, ledger, base_cp, origin)
}

pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
  ensure(o.witness_names.is_empty() || o.witness_names.len() == o.witness_keys.len(), || "`--witness-name` count must match `--witness-key` count".to_owned())?;
  ensure(o.witness_store.is_none() || !o.witness_keys.is_empty(), || "`--witness-store` requires at least one `--witness-key <path>`".to_owned())?;
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  let origin = o.origin.as_deref().unwrap_or(DEFAULT_LEDGER_ORIGIN);
  sign_and_write_ledger_checkpoint(Path::new(&o.ledger_path), &sk, origin, o.out_path.as_deref().map(Path::new), o.tile_dir.as_deref().map(PathBuf::from), |ledger, cp| {
    let base_cp = cp.clone();
    for (idx, wk_path) in o.witness_keys.iter().enumerate() {
      let wsk = load_secret_key(Path::new(wk_path))?;
      let w_name = o.witness_names.get(idx).cloned().unwrap_or_else(|| format!("witness-{}", &wsk.key_id().to_hex()[..16]));
      let log_cfg = WitnessLogConfig::with_public_key(origin, sk.public_key()).map_err(|e| format!("configure witness log origin: {e}"))?;
      let cosig = if let Some(ref store_dir) = o.witness_store {
        let dir = if o.witness_keys.len() == 1 { PathBuf::from(store_dir) } else { Path::new(store_dir).join(wsk.key_id().to_hex()) };
        let store = PosixWitnessStore::new(&dir).map_err(|e| format!("open witness store {}: {e}", dir.display()))?;
        cosign_with_witness_store(wsk, w_name, log_cfg, store, ledger, &base_cp, origin)?
      } else {
        cosign_with_witness_store(wsk, w_name, log_cfg, MemoryWitnessStore::new(), ledger, &base_cp, origin)?
      };
      cp.add_cosignature(cosig).map_err(|e| format!("attach witness cosignature: {e}"))?;
    }
    Ok(())
  })
}

pub fn run_sign_ledger_with_key(ledger_path: &Path, sk: &MlDsa65SecretKey, out_path: Option<&Path>) -> Result<SignLedgerOutput, String> {
  sign_and_write_ledger_checkpoint(ledger_path, sk, DEFAULT_LEDGER_ORIGIN, out_path, None, |_, _| Ok(()))
}

pub fn run_sign_ledger_at(ledger_path: &Path, secret_key_path: &Path, out_path: Option<&Path>) -> Result<SignLedgerOutput, String> {
  let sk = load_secret_key(secret_key_path)?;
  run_sign_ledger_with_key(ledger_path, &sk, out_path)
}

fn load_witness_trust_store_from_paths(paths: &[String]) -> Result<TrustStore, String> {
  merge_trust_stores_from_paths(
    paths,
    |raw| {
      let p = PathBuf::from(raw);
      let loaded = cordis_package_wasm::load_trust_store_from_path_with_roles(&p, KeyRoles::WITNESS).map_err(|e| format!("load witness trust store {}: {e}", p.display()))?;
      Ok((p, loaded))
    },
    |p, e| format!("merge witness trust store {}: {e}", p.display()),
  )
}

pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  run_verify_ledger_inner(Path::new(&o.ledger_path), o.sig_path.as_deref().map(Path::new), o)
}

pub fn run_verify_ledger_at(ledger_path: &Path, sig_path: Option<&Path>, trust_keys: &[String]) -> Result<VerifyLedgerOutput, String> {
  run_verify_ledger_inner(ledger_path, sig_path, &VerifyLedgerOptions { trust_keys: trust_keys.to_vec(), ..Default::default() })
}

fn run_verify_ledger_inner(ledger_path: &Path, explicit_sig_path: Option<&Path>, o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  let mut ledger = read_verified_ledger(ledger_path)?;
  let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
  let origin = o.origin.as_deref().unwrap_or(DEFAULT_LEDGER_ORIGIN);
  let verify_cp = explicit_sig_path.is_some() || !o.trust_keys.is_empty() || o.min_witnesses > 0 || !o.witness_trust_keys.is_empty();
  let (signature_path, out_origin, cp_opt, verified_witnesses) = if !verify_cp {
    (None, origin.to_owned(), None, 0)
  } else {
    ensure(!o.trust_keys.is_empty(), || "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned())?;
    let sp = explicit_sig_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
    let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
    let (store, now) = (load_trust_store_from_paths(&o.trust_keys, None)?, crate::trust::now_unix_secs("VerifyPolicy::at")?);
    let witness_store = (!o.witness_trust_keys.is_empty()).then(|| load_witness_trust_store_from_paths(&o.witness_trust_keys)).transpose()?;
    let mut policy = VerifyPolicy::with_trust_store(&store).with_origin(origin).at(now);
    if o.min_witnesses > 0 {
      policy = policy.with_min_witnesses(o.min_witnesses);
    }
    if let Some(ref ws) = witness_store {
      policy = policy.with_witness_store(ws);
    }
    if let Some(skew) = o.max_witness_skew {
      policy = policy.with_max_witness_skew_secs(skew);
    }
    let map_cp_err = |e| match e {
      cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
      other => format!("verify checkpoint failed: {other}"),
    };
    let verified_witnesses = if o.min_witnesses > 0 || witness_store.is_some() {
      ledger.verify_checkpoint_with_witness_timestamps(&cp, &policy).map_err(map_cp_err)?.len()
    } else {
      ledger.verify_checkpoint(&cp, &policy).map_err(map_cp_err)?;
      0
    };
    let out_origin = cp.origin.clone();
    (Some(sp), out_origin, Some(cp), verified_witnesses)
  };
  let tiles_verified = if let Some(ref td) = o.tile_dir {
    verify_ledger_tiles(&mut ledger, Path::new(td), cp_opt.as_ref())?;
    true
  } else {
    false
  };
  Ok(VerifyLedgerOutput {
    ledger_path: ledger_path.to_path_buf(),
    signature_path,
    origin: out_origin,
    entry_count,
    head_hash,
    signer_key_id: cp_opt.map(|cp| cp.key_id),
    verified_witnesses,
    tiles_verified,
  })
}
