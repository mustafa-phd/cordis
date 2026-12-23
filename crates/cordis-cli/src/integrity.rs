//! ML-DSA-65 keygen/signing/verification with zeroization and symlink-safe atomic key
//! writes, plus WIT contract, JSON Schema, and WASM plugin manifest tooling.

pub const DEFAULT_WIT_VERSION: &str = "0.2.0";
pub const SUPPORTED_WIT_VERSIONS: &[&str] = &["0.2.0"];
pub const CORDIS_PLUGIN_WIT_V0_2_0: &str =
    include_str!("../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");
pub const CORDIS_PLUGIN_WIT: &str = CORDIS_PLUGIN_WIT_V0_2_0;

pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
    let t = version.trim();
    match t.strip_prefix(['v', 'V']).unwrap_or(t) {
        "0.2.0" | "0.2" => Ok(("0.2.0", CORDIS_PLUGIN_WIT_V0_2_0)),
        o => Err(format!("unsupported WIT version {o:?} (supported: 0.2.0)")),
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::fmt;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use cordis_core::PostcardCodec;
    use cordis_core::integrity::{
        Blake3Hash, IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair,
        MlDsa65SecretKey,
    };
    use cordis_package_wasm::{
        WasmSignatureEnvelope, WasmTrustStore, decode_postcard, encode_postcard,
        validate_wasm_component_header,
    };
    use serde::{Deserialize, Serialize};

    use super::resolve_wit_contract;
    use crate::cli::{
        KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions,
        VerifyWasmOptions,
    };
    use crate::config::{find_wasm_sidecar_manifest, load_wasm_manifest_file};
    use crate::diagnostics::export_config_json_schema;

    const SECRET_KEY_FILE_VERSION: u16 = 1;

    fn wipe_bytes(buf: &mut [u8]) {
        buf.fill(0);
        std::hint::black_box(buf);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    struct SecretBytes(Vec<u8>);

    impl SecretBytes {
        fn new(bytes: Vec<u8>) -> Self {
            Self(bytes)
        }
    }

    impl std::ops::Deref for SecretBytes {
        type Target = [u8];

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl Drop for SecretBytes {
        fn drop(&mut self) {
            wipe_bytes(&mut self.0);
        }
    }

    #[derive(Serialize, Deserialize)]
    struct SecretKeyFileEnvelope {
        version: u16,
        secret_key_bytes: Vec<u8>,
    }

    impl Drop for SecretKeyFileEnvelope {
        fn drop(&mut self) {
            self.version = 0;
            std::hint::black_box(&mut self.version);
            wipe_bytes(&mut self.secret_key_bytes);
        }
    }

    macro_rules! impl_disp {
        ($($t:ty => |$s:ident, $f:ident| $b:expr;)*) => {
            $(impl fmt::Display for $t { fn fmt(&$s, $f: &mut fmt::Formatter<'_>) -> fmt::Result { $b } })*
        };
    }

    #[derive(Debug, Clone)]
    pub struct KeygenOutput {
        pub secret_key_path: PathBuf,
        pub public_key_path: PathBuf,
        pub key_id: Blake3Hash,
    }

    #[derive(Debug, Clone)]
    pub struct SignWasmOutput {
        pub wasm_path: PathBuf,
        pub signature_path: PathBuf,
        pub digest: Blake3Hash,
        pub signer_key_id: Blake3Hash,
        pub plugin_name: String,
    }

    #[derive(Debug, Clone)]
    pub struct SignLedgerOutput {
        pub ledger_path: PathBuf,
        pub signature_path: PathBuf,
        pub entry_count: u64,
        pub head_hash: Blake3Hash,
        pub signer_key_id: Blake3Hash,
    }

    #[derive(Debug, Clone)]
    pub struct VerifyLedgerOutput {
        pub ledger_path: PathBuf,
        pub signature_path: Option<PathBuf>,
        pub entry_count: u64,
        pub head_hash: Blake3Hash,
        pub signer_key_id: Option<Blake3Hash>,
    }

    #[derive(Debug, Clone)]
    pub struct VerifyWasmOutput {
        pub wasm_path: PathBuf,
        pub signature_path: PathBuf,
        pub digest: Blake3Hash,
        pub signer_key_id: Blake3Hash,
        pub plugin_name: Option<String>,
    }
    impl_disp! {
        KeygenOutput => |self, f| write!(f, "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}", self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex());
        SignWasmOutput => |self, f| write!(f, "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name, self.digest.to_hex(), self.signer_key_id.to_hex());
        SignLedgerOutput => |self, f| write!(f, "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), self.signature_path.display(), self.entry_count, self.head_hash.to_hex(), self.signer_key_id.to_hex());
        VerifyLedgerOutput => |self, f| match (&self.signature_path, &self.signer_key_id) {
            (Some(sig), Some(kid)) => write!(f, "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), sig.display(), self.entry_count, self.head_hash.to_hex(), kid.to_hex()),
            _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
        };
        VerifyWasmOutput => |self, f| write!(f, "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name.as_deref().unwrap_or("<unspecified>"), self.digest.to_hex(), self.signer_key_id.to_hex());
    }

    fn em(ctx: &str, e: impl fmt::Display) -> String {
        format!("{ctx}: {e}")
    }
    fn ensure_parent(p: &Path) -> Result<(), String> {
        if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(d).map_err(|e| em("create dir", e))?;
        }
        Ok(())
    }
    fn write_out(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
        ensure_parent(p)?;
        std::fs::write(p, b).map_err(|e| em(&format!("write {lbl}"), e))
    }
    fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
        let b = std::fs::read(p).map_err(|e| em("read wasm", e))?;
        validate_wasm_component_header(Some(p), &b).map_err(|e| em("invalid WASM component", e))?;
        Ok(b)
    }

    pub fn load_trust_store_from_paths(
        paths: &[String],
        base: Option<&Path>,
    ) -> Result<WasmTrustStore, String> {
        let mut store = WasmTrustStore::new();
        for raw in paths {
            let p = Path::new(raw);
            let res = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.map_or_else(|| p.to_path_buf(), |b| b.join(p))
            };
            store.extend_from(
                WasmTrustStore::load_from_path(&res).map_err(|e| em("load trust key", e))?,
            );
        }
        Ok(store)
    }

    fn decode_secret_key(b: &SecretBytes, p: &Path) -> Result<MlDsa65SecretKey, String> {
        if b.len() == ML_DSA_65_SECRET_KEY_LEN {
            return MlDsa65SecretKey::try_from_slice(b)
                .map_err(|e| em("invalid raw secret key", e));
        }
        let env: SecretKeyFileEnvelope =
            decode_postcard(b).map_err(|e| em("invalid secret key envelope", e))?;
        if env.version != SECRET_KEY_FILE_VERSION {
            return Err(format!(
                "unsupported secret key version {} in {}",
                env.version,
                p.display()
            ));
        }
        MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes)
            .map_err(|e| em("invalid secret key", e))
    }

    pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
        decode_secret_key(
            &SecretBytes::new(std::fs::read(p).map_err(|e| em("read secret key", e))?),
            p,
        )
    }

    pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
        let raw = tokio::fs::read(p)
            .await
            .map_err(|e| em("read secret key", e))?;
        decode_secret_key(&SecretBytes::new(raw), p)
    }

    fn random_temp_sibling(p: &Path) -> Result<PathBuf, String> {
        let mut r = [0u8; 16];
        getrandom::fill(&mut r).map_err(|e| em("CSPRNG failed", e))?;
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let name = format!(
            ".{}.tmp.{hex}",
            p.file_name().and_then(|n| n.to_str()).unwrap_or("key")
        );
        Ok(p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
    }

    fn create_and_write_key(p: &Path, b: &[u8], mode: u32, lbl: &str) -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f: File = opts.open(p).map_err(|e| em(&format!("create {lbl}"), e))?;
        if let Err(e) = f
            .write_all(b)
            .and_then(|()| f.flush())
            .and_then(|()| f.sync_all())
        {
            drop(f);
            let _ = std::fs::remove_file(p);
            return Err(em(&format!("write {lbl}"), e));
        }
        Ok(())
    }

    /// Writes a key file atomically via a unique sibling temporary file with strict
    /// permissions (`0o600` for secret keys), rejecting symlink destinations both with
    /// and without `--force`.
    fn write_key_file(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> Result<(), String> {
        ensure_parent(p)?;
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to overwrite symlink {lbl} {}",
                    p.display()
                ));
            }
            Ok(m) if m.is_dir() => {
                return Err(format!(
                    "refusing to overwrite directory {lbl} {}",
                    p.display()
                ));
            }
            Ok(_) if !force => {
                return Err(format!(
                    "refusing to overwrite existing {lbl} {} without --force",
                    p.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(em(&format!("inspect {lbl}"), e)),
        }
        let tmp = random_temp_sibling(p)?;
        create_and_write_key(&tmp, b, mode, "temp key")?;
        std::fs::rename(&tmp, p).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            em(&format!("replace {lbl}"), e)
        })
    }

    /// Writes a file atomically via a unique sibling temporary file and rename,
    /// refusing symlink or directory destinations.
    pub(crate) fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
        write_key_file(p, b, 0o644, lbl, true)
    }

    pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
        let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
        let kp = MlDsa65Keypair::generate().map_err(|e| em("keygen failed", e))?;
        let key_id = kp.public_key().key_id();
        let env = SecretKeyFileEnvelope {
            version: SECRET_KEY_FILE_VERSION,
            secret_key_bytes: kp.secret_key().to_bytes().to_vec(),
        };
        let sk_b = SecretBytes::new(encode_postcard(&env).map_err(|e| em("encode secret key", e))?);
        let pk_b = kp
            .public_key()
            .to_postcard()
            .map_err(|e| em("encode public key", e))?;
        write_key_file(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
        if let Err(err) = write_key_file(&pk_p, &pk_b, 0o644, "public key", o.force) {
            if !o.force {
                let _ = std::fs::remove_file(&sk_p);
            }
            return Err(err);
        }
        Ok(KeygenOutput {
            secret_key_path: sk_p,
            public_key_path: pk_p,
            key_id,
        })
    }

    pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
        let wp = PathBuf::from(&o.wasm_path);
        let (bytes, sk) = (
            read_valid_wasm(&wp)?,
            load_secret_key(Path::new(&o.secret_key_path))?,
        );
        let plugin_name = o
            .plugin_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                find_wasm_sidecar_manifest(&wp)
                    .and_then(|m| load_wasm_manifest_file(&m).ok())
                    .map(|m| m.name)
            })
            .or_else(|| wp.file_stem().and_then(|s| s.to_str()).map(String::from))
            .ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
        let env = WasmSignatureEnvelope::sign(&sk, &bytes, Some(plugin_name.clone()))
            .map_err(|e| em("sign failed", e))?;
        let sp = o.out_path.as_ref().map_or_else(
            || WasmSignatureEnvelope::sidecar_path_for(&wp),
            PathBuf::from,
        );
        write_out(
            &sp,
            &env.to_postcard().map_err(|e| e.to_string())?,
            "signature",
        )?;
        let (digest, signer_key_id) = (env.artifact_digest, env.key_id);
        Ok(SignWasmOutput {
            wasm_path: wp,
            signature_path: sp,
            digest,
            signer_key_id,
            plugin_name,
        })
    }

    pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
        let lp = PathBuf::from(&o.ledger_path);
        let raw = std::fs::read(&lp).map_err(|e| em("read ledger", e))?;
        let ledger =
            IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
        let cp = ledger
            .sign_checkpoint(&load_secret_key(Path::new(&o.secret_key_path))?)
            .map_err(|e| em("sign checkpoint", e))?;
        let sp = o.out_path.as_ref().map_or_else(
            || PathBuf::from(format!("{}.sig", lp.display())),
            PathBuf::from,
        );
        write_out(
            &sp,
            &cp.to_postcard().map_err(|e| e.to_string())?,
            "checkpoint",
        )?;
        let (entry_count, head_hash, signer_key_id) = (cp.entry_count, cp.head_hash, cp.key_id);
        Ok(SignLedgerOutput {
            ledger_path: lp,
            signature_path: sp,
            entry_count,
            head_hash,
            signer_key_id,
        })
    }

    pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
        let lp = PathBuf::from(&o.ledger_path);
        let raw = std::fs::read(&lp).map_err(|e| em("read ledger", e))?;
        let ledger =
            IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
        let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
        if o.sig_path.is_none() && o.trust_keys.is_empty() {
            return Ok(VerifyLedgerOutput {
                ledger_path: lp,
                signature_path: None,
                entry_count,
                head_hash,
                signer_key_id: None,
            });
        }
        if o.trust_keys.is_empty() {
            return Err(
                "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned(),
            );
        }
        let sp = o
            .sig_path
            .as_ref()
            .map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
        let sig_raw = std::fs::read(&sp).map_err(|e| em("read checkpoint", e))?;
        let cp =
            LedgerCheckpoint::from_postcard(&sig_raw).map_err(|e| em("invalid checkpoint", e))?;
        let store = load_trust_store_from_paths(&o.trust_keys, None)?;
        let Some(pk) = store.get(&cp.key_id) else {
            return Err(format!(
                "verify checkpoint failed: untrusted signer key {}",
                cp.key_id.to_hex()
            ));
        };
        ledger
            .verify_checkpoint(&cp, pk)
            .map_err(|e| em("verify checkpoint failed", e))?;
        Ok(VerifyLedgerOutput {
            ledger_path: lp,
            signature_path: Some(sp),
            entry_count,
            head_hash,
            signer_key_id: Some(cp.key_id),
        })
    }

    pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
        let wp = PathBuf::from(&o.wasm_path);
        let bytes = read_valid_wasm(&wp)?;
        let sp = o.sig_path.as_ref().map_or_else(
            || WasmSignatureEnvelope::sidecar_path_for(&wp),
            PathBuf::from,
        );
        let raw = std::fs::read(&sp).map_err(|e| em("read sig", e))?;
        let env = WasmSignatureEnvelope::from_postcard(&raw).map_err(|e| em("invalid sig", e))?;
        load_trust_store_from_paths(&o.trust_keys, None)?
            .verify_envelope(&bytes, &env, o.plugin_name.as_deref())
            .map_err(|e| em("verify failed", e))?;
        let (digest, signer_key_id, plugin_name) =
            (env.artifact_digest, env.key_id, env.plugin_name);
        Ok(VerifyWasmOutput {
            wasm_path: wp,
            signature_path: sp,
            digest,
            signer_key_id,
            plugin_name,
        })
    }

    pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
        let (v, content) = resolve_wit_contract(version)?;
        let Some(p) = out_path else {
            return Ok(content.to_string());
        };
        write_out(Path::new(p), content.as_bytes(), "WIT")?;
        Ok(format!(
            "Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)",
            content.len()
        ))
    }

    pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
        let schema = export_config_json_schema(service)?;
        let Some(p) = out_path else {
            return Ok(schema);
        };
        write_out(Path::new(p), schema.as_bytes(), "schema")?;
        Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
    }

    pub fn default_manifest_output_path(input: &Path) -> PathBuf {
        let s = input.to_string_lossy();
        let stem = s
            .strip_suffix(".manifest.json")
            .or_else(|| s.strip_suffix(".json"))
            .unwrap_or(&s);
        PathBuf::from(format!("{stem}.manifest"))
    }

    pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
        match action {
            ManifestAction::Compile {
                input_path,
                out_path,
            } => {
                let ip = Path::new(input_path);
                let m = load_wasm_manifest_file(ip)?;
                let b = encode_postcard(&m).map_err(|e| em("encode manifest", e))?;
                let op = out_path
                    .as_ref()
                    .map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
                write_out(&op, &b, "manifest")?;
                Ok(format!(
                    "Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes",
                    ip.display(),
                    op.display(),
                    m.name,
                    b.len()
                ))
            }
            ManifestAction::Inspect { path, json } => {
                let m = load_wasm_manifest_file(Path::new(path))?;
                if *json {
                    serde_json::to_string_pretty(&m).map_err(|e| e.to_string())
                } else {
                    Ok(format!(
                        "Manifest: {path}\nName    : {}\nInject  : {:?}",
                        m.name, m.inject
                    ))
                }
            }
            ManifestAction::Validate { path, json } => {
                let m = load_wasm_manifest_file(Path::new(path))?;
                if *json {
                    serde_json::to_string(&serde_json::json!({
                        "path": path,
                        "name": m.name,
                        "valid": true,
                    }))
                    .map_err(|e| e.to_string())
                } else {
                    Ok(format!("OK: valid WASM manifest {path} ({})", m.name))
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::*;
