mod commands;
mod transport;

pub(crate) use commands::run_oci_pull_with_extra_keys;
pub use commands::{run_oci_login, run_oci_logout, run_oci_pull, run_oci_push};

use crate::cli::OciAction;
use crate::commands::CommandOutput;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(super) const MAX_OCI_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_CA_CERT_BYTES: usize = 1024 * 1024;
pub(super) const MAX_OCI_REDIRECT_HOPS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct OciDescriptor {
  #[serde(rename = "mediaType")]
  pub(super) media_type: String,
  pub(super) digest: String,
  pub(super) size: u64,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub(super) annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct OciManifest {
  #[serde(rename = "schemaVersion")]
  pub(super) schema_version: u32,
  #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
  pub(super) media_type: Option<String>,
  pub(super) config: OciDescriptor,
  pub(super) layers: Vec<OciDescriptor>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub(super) annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PulledOciManifest {
  #[serde(rename = "schemaVersion")]
  pub(super) schema_version: u32,
  #[serde(rename = "mediaType", default)]
  pub(super) media_type: Option<String>,
  #[serde(default)]
  pub(super) config: Option<OciDescriptor>,
  #[serde(default)]
  pub(super) layers: Option<Vec<OciDescriptor>>,
  #[serde(default)]
  pub(super) manifests: Option<Vec<OciDescriptor>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciPushOutput {
  pub reference: String,
  pub digest: String,
  pub manifest_bytes: usize,
  pub wasm_digest: String,
  pub wasm_bytes: usize,
  pub layers_uploaded: usize,
  pub sidecars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciPullOutput {
  pub reference: String,
  pub digest: String,
  pub wasm_path: PathBuf,
  pub wasm_digest: String,
  pub wasm_bytes: usize,
  pub cache_hits: usize,
  pub verified: bool,
  pub tuf_verified: bool,
  pub sidecars: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciLoginOutput {
  pub server: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  pub storage: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub helper: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciLogoutOutput {
  pub server: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub helper: Option<String>,
  pub removed_from_config: bool,
}

pub async fn run_oci(action: &OciAction) -> Result<CommandOutput, String> {
  match action {
    OciAction::Push(o) => {
      let out = run_oci_push(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else {
        Ok(CommandOutput::Status(format!("Pushed {} ({})\n  wasm: {} ({} bytes, {} blob(s) uploaded)", out.reference, out.digest, out.wasm_digest, out.wasm_bytes, out.layers_uploaded)))
      }
    }
    OciAction::Pull(o) => {
      let out = run_oci_pull(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else {
        let ver = if out.verified { ", ML-DSA-65 verified" } else { "" };
        Ok(CommandOutput::Status(format!("Pulled {} ({}) -> {} ({} bytes, {} cache hit(s){ver})", out.reference, out.digest, out.wasm_path.display(), out.wasm_bytes, out.cache_hits)))
      }
    }
    OciAction::Login(o) => {
      let out = run_oci_login(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else if let Some(ref helper) = out.helper {
        Ok(CommandOutput::Status(format!("Logged in to {} (stored via credential helper `{helper}`)", out.server)))
      } else {
        let loc = out.config_path.as_deref().map_or_else(|| "Docker config".to_owned(), |p| p.display().to_string());
        Ok(CommandOutput::Status(format!("Logged in to {} (stored in `{loc}`)", out.server)))
      }
    }
    OciAction::Logout(o) => {
      let out = run_oci_logout(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else if out.helper.is_some() || out.removed_from_config {
        Ok(CommandOutput::Status(format!("Logged out of {}", out.server)))
      } else {
        Ok(CommandOutput::Status(format!("No stored credentials found for {}", out.server)))
      }
    }
  }
}
