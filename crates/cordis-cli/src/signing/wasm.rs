use super::envelope::{load_secret_key_with_password_stdin, resolve_secret_key_source};
use super::policy::load_trust_store_from_paths;
use super::{SignWasmOutput, VerifyWasmOutput, write_file_atomic};
use crate::cli::{SignWasmOptions, VerifyWasmOptions};
use crate::wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file};
use crate::{MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, ensure, read_bounded_bytes};
use cordis_integrity::MlDsa65SecretKey;
use cordis_package_wasm::{
  AttestationValue, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, WasmHostError, WasmPluginManifest, encode_wasm_envelope, manifest_canonical_digest,
  sign_wasm_artifact_with_window, sign_wasm_slsa_provenance, validate_wasm_component_header, verify_wasm_slsa_provenance, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) fn resolve_wasm_plugin_name_with_manifest(wasm_path: &Path, explicit_override: Option<&str>, manifest: Option<&WasmPluginManifest>, explicit_id: Option<&str>) -> Option<String> {
  [explicit_override, manifest.map(|m| m.name.as_str()), explicit_id, wasm_path.file_stem().and_then(|s| s.to_str())].into_iter().flatten().map(str::trim).find(|s| !s.is_empty()).map(String::from)
}

fn load_sign_or_verify_manifest(wasm_path: &Path, explicit_manifest: Option<&str>) -> Result<Option<WasmPluginManifest>, String> {
  explicit_manifest.map_or_else(
    || load_confined_sidecar_manifest(wasm_path, None).map_err(|e| format!("load sidecar manifest: {e}")).map(|opt| opt.map(|(_, m)| m)),
    |mp| load_wasm_manifest_file(Path::new(mp)).map(Some),
  )
}

fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
  let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| format!("read wasm: {e}"))?;
  validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
  Ok(b)
}

pub fn run_sign_wasm_with_key(o: &SignWasmOptions, sk: &MlDsa65SecretKey) -> Result<SignWasmOutput, String> {
  if let (Some(nb), Some(exp)) = (o.not_before, o.expires_at) {
    ensure(nb <= exp, || format!("invalid validity window: `--not-before` ({nb}) cannot exceed `--expires-at` ({exp})"))?;
  }
  let wp = PathBuf::from(&o.wasm_path);
  let bytes = read_valid_wasm(&wp)?;
  let manifest = load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?;
  let pname = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
  let env = sign_wasm_artifact_with_window(sk, &bytes, Some(pname.clone()), manifest.as_ref(), o.not_before, o.expires_at).map_err(|e| format!("sign failed: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  write_file_atomic(&sp, &encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
  let provenance_path = if o.provenance || o.provenance_out.is_some() {
    let builder_id = o.builder_id.as_deref().unwrap_or(DEFAULT_SLSA_BUILDER_ID);
    let build_type = o.build_type.as_deref().unwrap_or(DEFAULT_SLSA_BUILD_TYPE);
    let mut external_parameters = BTreeMap::new();
    external_parameters.insert("pluginName".into(), AttestationValue::String(pname.clone()));
    if let Some(ref m) = manifest {
      external_parameters.insert("manifestDigest".into(), AttestationValue::String(manifest_canonical_digest(m).to_hex()));
    }
    let prov_env = sign_wasm_slsa_provenance(sk, &bytes, pname.clone(), builder_id, build_type, external_parameters, Vec::new()).map_err(|e| format!("sign provenance failed: {e}"))?;
    let prov_json = prov_env.to_json().map_err(|e| format!("encode provenance: {e}"))?;
    let pp = o.provenance_out.as_deref().map_or_else(|| wasm_provenance_sidecar_path(&wp), PathBuf::from);
    write_file_atomic(&pp, prov_json.as_bytes(), "provenance")?;
    Some(pp)
  } else {
    None
  };
  Ok(SignWasmOutput {
    wasm_path: wp,
    signature_path: sp,
    digest: env.body.artifact_digest,
    signer_key_id: env.key_id,
    plugin_name: pname,
    not_before: env.body.not_before,
    expires_at: env.body.expires_at,
    provenance_path,
  })
}

pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  run_sign_wasm_with_key(o, &sk)
}

pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
  ensure(!o.trust_keys.is_empty(), || "missing required `--trust-key <path>` to verify WASM signature".to_owned())?;
  let (wp, store) = (PathBuf::from(&o.wasm_path), load_trust_store_from_paths(&o.trust_keys, None)?);
  let sp = o.sig_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  let (bytes, manifest, sig_bytes, missing_err) = if o.sig_path.is_none() && o.manifest_path.is_none() {
    let b = cordis_package_wasm::read_confined_wasm_bundle(&wp, None, MAX_WASM_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read wasm bundle: {e}"))?;
    validate_wasm_component_header(Some(&wp), &b.wasm_bytes).map_err(|e| format!("invalid WASM component: {e}"))?;
    let m = cordis_package_wasm::manifest::sidecar_io::decode_optional_sidecar(b.manifest_path.as_deref(), b.manifest_bytes.as_deref()).map_err(|e| format!("verify failed: {e}"))?.map(|(_, m)| m);
    (b.wasm_bytes, m, b.sig_bytes, format!("read sig: {}", WasmHostError::MissingSignature { path: sp.clone() }))
  } else {
    let (sig_bytes, missing_err) = match read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES) {
      Ok(sb) => (Some(sb), String::new()),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound && o.sig_path.is_none() => (None, format!("read sig: {e}")),
      Err(e) => return Err(format!("read sig: {e}")),
    };
    (read_valid_wasm(&wp)?, load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?, sig_bytes, missing_err)
  };
  let env = cordis_package_wasm::manifest::sidecar_io::decode_bundle_envelope(sig_bytes.as_deref(), manifest.as_ref()).map_err(|e| format!("invalid sig: {e}"))?.ok_or(missing_err)?;
  let expected_name = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None);
  let mode = if o.manifest_path.is_some() { crate::wasm_host::ManifestCheckMode::Explicit } else { crate::wasm_host::ManifestCheckMode::Strict };
  crate::wasm_host::verify_wasm_bundle_envelope(&store, &wp, &bytes, &env, manifest.as_ref(), expected_name.as_deref(), mode).map_err(|e| format!("verify failed: {e}"))?;
  let (provenance_path, provenance_builder_id, provenance_build_type) = {
    let builders: Vec<String> = o.builder_id.iter().cloned().collect();
    let build_types: Vec<String> = o.build_type.iter().cloned().collect();
    if let Some(policy) = crate::runtime::build_slsa_provenance_policy(o.provenance_path.is_some(), &builders, &build_types, o.provenance_max_age_secs, o.provenance_min_finished_on_unix_secs)? {
      let pp = o.provenance_path.as_deref().map_or_else(|| wasm_provenance_sidecar_path(&wp), PathBuf::from);
      let prov_bytes = read_bounded_bytes(&pp, MAX_DSSE_ENVELOPE_BYTES).map_err(|e| format!("read provenance {}: {e}", pp.display()))?;
      let prov_json = std::str::from_utf8(&prov_bytes).map_err(|e| format!("invalid provenance UTF-8: {e}"))?;
      let prov_env = DsseEnvelope::from_json(prov_json).map_err(|e| format!("invalid provenance envelope: {e}"))?;
      let subject_name = expected_name.as_deref();
      let (_, stmt) = verify_wasm_slsa_provenance(&store, &bytes, &prov_env, subject_name, &policy).map_err(|e| format!("verify provenance failed: {e}"))?;
      (Some(pp), Some(stmt.predicate.run_details.builder.id), Some(stmt.predicate.build_definition.build_type))
    } else {
      (None, None, None)
    }
  };
  Ok(VerifyWasmOutput {
    wasm_path: wp,
    signature_path: sp,
    digest: env.body.artifact_digest,
    signer_key_id: env.key_id,
    plugin_name: env.body.plugin_name,
    provenance_path,
    provenance_builder_id,
    provenance_build_type,
  })
}
