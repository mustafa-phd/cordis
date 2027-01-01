use super::engine::{build_inspection_engine_and_linker, validate_wasm_component_header};
use crate::{error::WasmHostError, manifest::WasmPluginManifest};
use cordis_integrity::{Blake3Hash, blake3_hash, ser_blake3_hex};
use serde::Serialize;
use std::{collections::BTreeMap, fmt, path::Path};
use wasmtime::component::{Component as WasmComponent, types::ComponentItem};

/// Target Cordis or WASI world detected from a component's exported WIT interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetectedWasmWorld {
  CordisPlugin,
  WasiHttpProxy,
  WasiMessagingHandler,
  WasiCliCommand,
  Unknown,
}

impl DetectedWasmWorld {
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::CordisPlugin => "cordis:plugin@1.0.0",
      Self::WasiHttpProxy => "wasi:http/proxy@0.2.x",
      Self::WasiMessagingHandler => "wasi:messaging/incoming-handler@0.2.0-draft",
      Self::WasiCliCommand => "wasi:cli/command@0.2.x",
      Self::Unknown => "unknown",
    }
  }
}

impl fmt::Display for DetectedWasmWorld {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// Reflected top-level import or export entry on a Component Model binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmComponentInterface {
  pub name: String,
  pub kind: &'static str,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub items: Vec<String>,
}

/// Host capability inferred from one or more imported WIT interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InferredCapability {
  pub capability: &'static str,
  pub imports: Vec<String>,
}

/// Result of verifying component imports against the live Cordis host linker via `instantiate_pre`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmLinkCheckResult {
  pub ok: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

/// Comparison between capabilities inferred from a WASM component and a Cordis manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmManifestCapabilityDiff {
  pub manifest_name: String,
  pub missing_capabilities: Vec<&'static str>,
  pub unused_capabilities: Vec<&'static str>,
}

/// Read-only inspection report for a compiled Component Model `.wasm` binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmComponentInspection {
  pub size_bytes: usize,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub digest: Blake3Hash,
  pub world: DetectedWasmWorld,
  pub imports: Vec<WasmComponentInterface>,
  pub exports: Vec<WasmComponentInterface>,
  pub inferred_capabilities: Vec<InferredCapability>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub link_check: Option<WasmLinkCheckResult>,
}

const CAPABILITY_EXACT_RULES: &[(&str, &str)] = &[
  ("wasi:http/outgoing-handler", "allowed_outbound_hosts"),
  ("wasi:cli/environment", "allowed_env"),
  ("cordis:plugin/host", "cordis_host_rpc_events"),
  ("wasmcloud:secrets/reveal", "allowed_secret_reveals"),
];

const CAPABILITY_PREFIX_RULES: &[(&str, &str)] = &[
  ("wasi:sockets/", "allowed_outbound_hosts"),
  ("wasi:keyvalue/", "allowed_kv_stores"),
  ("wasi:config/", "allowed_variables"),
  ("wasi:blobstore/", "allowed_blob_containers"),
  ("wasi:messaging/", "allowed_messaging_topics"),
  ("cordis:sql/", "allowed_sql_databases"),
  ("wasmcloud:secrets/", "allowed_secrets"),
  ("wasi:filesystem/", "fs_root"),
];

const ALL_MANIFEST_CAPABILITIES: &[&str] = &[
  "allowed_outbound_hosts", "allowed_kv_stores", "allowed_variables", "allowed_blob_containers", "allowed_messaging_topics", "allowed_sql_databases", "allowed_secrets", "allowed_secret_reveals",
  "fs_root", "allowed_env", "cordis_host_rpc_events",
];

/// Maps a WIT interface name (with optional `@version`) to its inferred Cordis host capability.
pub fn infer_capability_for_wit_interface(iface: &str) -> Option<&'static str> {
  let base = iface.split('@').next().unwrap_or(iface);
  for &(exact, cap) in CAPABILITY_EXACT_RULES {
    if base == exact {
      return Some(cap);
    }
  }
  for &(prefix, cap) in CAPABILITY_PREFIX_RULES {
    if base.starts_with(prefix) {
      return Some(cap);
    }
  }
  None
}

pub(super) fn is_wasi_http_incoming_handler(name: &str) -> bool {
  name == "wasi:http/incoming-handler" || name.strip_prefix("wasi:http/incoming-handler@0.2.").is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn is_wasi_messaging_incoming_handler(name: &str) -> bool {
  name == "wasi:messaging/incoming-handler" || name == "wasi:messaging/incoming-handler@0.2.0-draft"
}

pub(super) fn is_wasi_cli_run(name: &str) -> bool {
  name == "wasi:cli/run" || name.starts_with("wasi:cli/run@0.2.")
}

/// Detects the target Cordis world from a component's exported WIT interface names.
pub fn detect_component_world_from_exports<'a>(exports: impl IntoIterator<Item = &'a str>) -> DetectedWasmWorld {
  let (mut has_http, mut has_messaging, mut has_cli) = (false, false, false);
  for name in exports {
    if name == "cordis:plugin/guest@1.0.0" {
      return DetectedWasmWorld::CordisPlugin;
    }
    has_http |= is_wasi_http_incoming_handler(name);
    has_messaging |= is_wasi_messaging_incoming_handler(name);
    has_cli |= is_wasi_cli_run(name);
  }
  if has_http {
    DetectedWasmWorld::WasiHttpProxy
  } else if has_messaging {
    DetectedWasmWorld::WasiMessagingHandler
  } else if has_cli {
    DetectedWasmWorld::WasiCliCommand
  } else {
    DetectedWasmWorld::Unknown
  }
}

fn manifest_grants_capability(manifest: &WasmPluginManifest, cap: &str) -> bool {
  match cap {
    "allowed_outbound_hosts" => !manifest.allowed_outbound_hosts.is_empty(),
    "allowed_kv_stores" => !manifest.allowed_kv_stores.is_empty(),
    "allowed_variables" => !manifest.allowed_variables.is_empty(),
    "allowed_blob_containers" => !manifest.allowed_blob_containers.is_empty(),
    "allowed_messaging_topics" => !manifest.allowed_messaging_topics.is_empty(),
    "allowed_sql_databases" => !manifest.allowed_sql_databases.is_empty(),
    "allowed_secrets" => !manifest.allowed_secrets.is_empty(),
    "allowed_secret_reveals" => !manifest.allowed_secret_reveals.is_empty(),
    "fs_root" => manifest.fs_root.is_some() || manifest.wasi.as_ref().is_some_and(|w| !w.preopened_dirs.is_empty()),
    "allowed_env" => !manifest.allowed_env.is_empty(),
    "cordis_host_rpc_events" => !manifest.inject.is_empty() || !manifest.allowed_events.is_empty() || !manifest.allowed_provides.is_empty(),
    _ => false,
  }
}

/// Compares capabilities inferred from a component's WIT imports against a Cordis manifest.
pub fn diff_manifest_capabilities(inferred: &[InferredCapability], manifest: &WasmPluginManifest) -> WasmManifestCapabilityDiff {
  let mut missing_capabilities = Vec::new();
  for entry in inferred {
    if !manifest_grants_capability(manifest, entry.capability) {
      missing_capabilities.push(entry.capability);
    }
  }
  let mut unused_capabilities = Vec::new();
  for &cap in ALL_MANIFEST_CAPABILITIES {
    if manifest_grants_capability(manifest, cap) && !inferred.iter().any(|entry| entry.capability == cap) {
      unused_capabilities.push(cap);
    }
  }
  WasmManifestCapabilityDiff { manifest_name: manifest.name.clone(), missing_capabilities, unused_capabilities }
}

fn reflect_component_item(engine: &wasmtime::Engine, name: &str, item: ComponentItem) -> WasmComponentInterface {
  let (kind, mut items) = match item {
    ComponentItem::ComponentFunc(_) => ("func", Vec::new()),
    ComponentItem::CoreFunc(_) => ("core-func", Vec::new()),
    ComponentItem::Module(_) => ("module", Vec::new()),
    ComponentItem::Component(_) => ("component", Vec::new()),
    ComponentItem::ComponentInstance(inst) => ("instance", inst.exports(engine).map(|(n, _)| n.to_owned()).collect()),
    ComponentItem::Type(_) => ("type", Vec::new()),
    ComponentItem::Resource(_) => ("resource", Vec::new()),
  };
  items.sort_unstable();
  WasmComponentInterface { name: name.to_owned(), kind, items }
}

/// Performs read-only inspection of a compiled WebAssembly Component Model binary without
/// instantiating or executing guest code.
pub fn inspect_wasm_component(path: Option<&Path>, bytes: &[u8], check_link: bool) -> Result<WasmComponentInspection, WasmHostError> {
  validate_wasm_component_header(path, bytes)?;
  let digest = blake3_hash(bytes);
  let (engine, linker) = build_inspection_engine_and_linker(check_link)?;
  let component = WasmComponent::new(engine, bytes)?;
  let ty = component.component_type();

  let mut imports: Vec<WasmComponentInterface> = ty.imports(engine).map(|(name, item)| reflect_component_item(engine, name, item.ty)).collect();
  imports.sort_unstable_by(|a, b| a.name.cmp(&b.name));

  let mut exports: Vec<WasmComponentInterface> = ty.exports(engine).map(|(name, item)| reflect_component_item(engine, name, item.ty)).collect();
  exports.sort_unstable_by(|a, b| a.name.cmp(&b.name));

  let world = detect_component_world_from_exports(exports.iter().map(|e| e.name.as_str()));

  let mut caps: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
  for imp in &imports {
    if let Some(cap) = infer_capability_for_wit_interface(&imp.name) {
      caps.entry(cap).or_default().push(imp.name.clone());
    }
  }
  let inferred_capabilities = caps.into_iter().map(|(capability, imports)| InferredCapability { capability, imports }).collect();

  let link_check = linker.map(|l| match l.instantiate_pre(&component) {
    Ok(_) => WasmLinkCheckResult { ok: true, error: None },
    Err(err) => WasmLinkCheckResult { ok: false, error: Some(err.to_string()) },
  });

  Ok(WasmComponentInspection { size_bytes: bytes.len(), digest, world, imports, exports, inferred_capabilities, link_check })
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(super) fn find_exported_handle_fn(engine: &wasmtime::Engine, component: &WasmComponent, matches_iface: fn(&str) -> bool) -> Option<(String, wasmtime::component::ComponentExportIndex)> {
  component.component_type().exports(engine).find_map(|(name, _)| {
    if !matches_iface(name) {
      return None;
    }
    let iface_idx = component.get_export_index(None, name)?;
    let handle_idx = component.get_export_index(Some(&iface_idx), "handle")?;
    Some((name.to_owned(), handle_idx))
  })
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(super) struct IncomingHandlerPre<Params, Results> {
  instance_pre: wasmtime::component::InstancePre<super::store::WasmStoreState>,
  handle_index: wasmtime::component::ComponentExportIndex,
  _marker: std::marker::PhantomData<fn(Params) -> Results>,
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl<Params, Results> IncomingHandlerPre<Params, Results>
where
  Params: wasmtime::component::ComponentNamedList + wasmtime::component::Lower,
  Results: wasmtime::component::ComponentNamedList + wasmtime::component::Lift,
{
  pub(super) fn new(instance_pre: wasmtime::component::InstancePre<super::store::WasmStoreState>, handle_index: wasmtime::component::ComponentExportIndex) -> Self {
    Self { instance_pre, handle_index, _marker: std::marker::PhantomData }
  }
  pub(super) async fn instantiate_async(&self, store: &mut wasmtime::Store<super::store::WasmStoreState>) -> wasmtime::Result<IncomingHandler<Params, Results>> {
    let instance = self.instance_pre.instantiate_async(&mut *store).await?;
    Ok(IncomingHandler { handle: instance.get_typed_func::<Params, Results>(&mut *store, &self.handle_index)? })
  }
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(super) struct IncomingHandler<Params, Results> {
  handle: wasmtime::component::TypedFunc<Params, Results>,
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl<Params, Results> IncomingHandler<Params, Results>
where
  Params: wasmtime::component::ComponentNamedList + wasmtime::component::Lower + Send + Sync,
  Results: wasmtime::component::ComponentNamedList + wasmtime::component::Lift + Send + Sync + 'static,
{
  pub(super) async fn call(&self, store: &mut wasmtime::Store<super::store::WasmStoreState>, params: Params) -> wasmtime::Result<Results> {
    self.handle.call_async(store, params).await
  }
}
