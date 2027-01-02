use super::{
  capability::WasmCapabilitySet,
  engine::{instantiate_plugin_pre, validate_wasm_component_header},
  handle::PluginPre,
  store::{WasmStoreState, charge_host_call},
};
use crate::{
  manifest::WasmWasiPolicy,
  signature::{DsseEnvelope, TufMetadataBundle, WasmSignedEnvelope},
};
use cordis_integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use std::{collections::HashMap, sync::Arc};
use wasmtime::{
  Engine,
  component::{
    Component as WasmComponent, ComponentExportIndex, InstancePre, Linker, Resource, ResourceAny, ResourceType, Val,
    types::{ComponentItem, Type},
  },
};

struct ComposedResourceHandle {
  inner: ResourceAny,
  owner_slot: usize,
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  _reservation: super::store::HostHeapReservation,
}

/// A local or configured WASM component whose exported WIT interfaces can be imported
/// by another component compiled and instantiated in the same runtime.
#[derive(Debug, Clone)]
pub struct WasmComponentDependency {
  pub name: String,
  pub bytes: Arc<[u8]>,
  pub envelope: Option<WasmSignedEnvelope>,
  pub provenance: Option<DsseEnvelope>,
  pub tuf_metadata: Option<TufMetadataBundle>,
  pub expected_blake3: Option<String>,
  pub manifest_digest: Option<Blake3Hash>,
  pub capabilities: Option<WasmCapabilitySet>,
  pub fs_root: Option<String>,
  pub wasi_policy: Option<WasmWasiPolicy>,
}

impl WasmComponentDependency {
  pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
    Self {
      name: name.into(),
      bytes: Arc::from(bytes.into()),
      envelope: None,
      provenance: None,
      tuf_metadata: None,
      expected_blake3: None,
      manifest_digest: None,
      capabilities: None,
      fs_root: None,
      wasi_policy: None,
    }
  }

  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_provenance(provenance: DsseEnvelope) => provenance = Some(provenance);
    with_tuf_metadata(tuf_metadata: TufMetadataBundle) => tuf_metadata = Some(tuf_metadata);
    with_expected_blake3(expected: impl Into<String>) => expected_blake3 = Some(expected.into());
    with_manifest_digest(digest: Blake3Hash) => manifest_digest = Some(digest);
    with_capabilities(capabilities: WasmCapabilitySet) => capabilities = Some(capabilities);
    with_fs_root(fs_root: impl Into<String>) => fs_root = Some(fs_root.into());
    with_wasi_policy(wasi_policy: WasmWasiPolicy) => wasi_policy = Some(wasi_policy);
  }

  pub fn digest(&self) -> Blake3Hash {
    blake3_hash(&self.bytes)
  }
}

pub(super) fn composition_cache_key(root_digest: Blake3Hash, deps: &[WasmComponentDependency]) -> Blake3Hash {
  if deps.is_empty() {
    return root_digest;
  }
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:wasm:composed:v1\0").update(root_digest.as_bytes());
  for dep in deps {
    h.update_len_prefixed(dep.name.as_bytes()).update(dep.digest().as_bytes());
  }
  h.finalize()
}

pub(super) fn composition_state_digest(root_digest: Blake3Hash, deps: &[WasmComponentDependency]) -> Blake3Hash {
  if deps.is_empty() {
    return root_digest;
  }
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:wasm:composed-state:v1\0").update(root_digest.as_bytes()).update(&(deps.len() as u64).to_le_bytes());
  for dep in deps {
    h.update_len_prefixed(dep.name.as_bytes()).update(dep.digest().as_bytes());
    match dep.manifest_digest {
      Some(md) => {
        h.update(&[1]).update(md.as_bytes());
      }
      None => {
        h.update(&[0]);
      }
    }
    match dep.expected_blake3.as_deref() {
      Some(hex) => {
        h.update(&[1]).update_len_prefixed(hex.as_bytes());
      }
      None => {
        h.update(&[0]);
      }
    }
    match dep.fs_root.as_deref() {
      Some(fs) => {
        h.update(&[1]).update_len_prefixed(fs.as_bytes());
      }
      None => {
        h.update(&[0]);
      }
    }
    let _ = h.update_postcard(&dep.envelope);
    let _ = h.update_postcard(&dep.provenance);
    match dep.tuf_metadata.as_ref() {
      Some(tuf) => {
        h.update(&[1]).update_len_prefixed(&tuf.timestamp_bytes).update_len_prefixed(&tuf.snapshot_bytes).update_len_prefixed(&tuf.targets_bytes);
        match tuf.target_path.as_deref() {
          Some(tp) => {
            h.update(&[1]).update_len_prefixed(tp.as_bytes());
          }
          None => {
            h.update(&[0]);
          }
        }
      }
      None => {
        h.update(&[0]);
      }
    }
    match dep.capabilities.as_ref() {
      Some(caps) => {
        h.update(&[1]);
        caps.hash_canonical_postcard(&mut h);
      }
      None => {
        h.update(&[0]);
      }
    }
    let _ = h.update_postcard(&dep.wasi_policy);
  }
  h.finalize()
}

#[derive(Clone, Copy)]
struct FuncCallMeta {
  export_idx: ComponentExportIndex,
  params_may_have_resource: bool,
  results_may_have_resource: bool,
  params_fixed_bytes: Option<usize>,
  results_fixed_bytes: Option<usize>,
}

fn type_has_resource(ty: &Type, depth: usize) -> bool {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return true;
  }
  match ty {
    Type::Own(_) | Type::Borrow(_) => true,
    Type::List(l) => type_has_resource(&l.ty(), depth + 1),
    Type::Tuple(t) => t.types().any(|elem| type_has_resource(&elem, depth + 1)),
    Type::Record(r) => r.fields().any(|f| type_has_resource(&f.ty, depth + 1)),
    Type::Variant(v) => v.cases().any(|c| c.ty.is_some_and(|ct| type_has_resource(&ct, depth + 1))),
    Type::Option(o) => type_has_resource(&o.ty(), depth + 1),
    Type::Result(r) => r.ok().is_some_and(|ok| type_has_resource(&ok, depth + 1)) || r.err().is_some_and(|err| type_has_resource(&err, depth + 1)),
    _ => false,
  }
}

fn type_fixed_bytes(ty: &Type, depth: usize) -> Option<usize> {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return None;
  }
  match ty {
    Type::Bool | Type::S8 | Type::U8 | Type::S16 | Type::U16 | Type::S32 | Type::U32 | Type::Float32 | Type::Char => Some(8),
    Type::S64 | Type::U64 | Type::Float64 | Type::Own(_) | Type::Borrow(_) => Some(16),
    Type::Tuple(t) => {
      let mut total = 0usize;
      let mut count = 0usize;
      for elem in t.types() {
        count += 1;
        total = total.saturating_add(type_fixed_bytes(&elem, depth + 1)?);
      }
      Some(total.saturating_add(count.saturating_mul(8)))
    }
    Type::Record(r) => {
      let mut total = 0usize;
      for f in r.fields() {
        total = total.saturating_add(f.name.len()).saturating_add(type_fixed_bytes(&f.ty, depth + 1)?);
      }
      Some(total)
    }
    _ => None,
  }
}

fn build_func_call_meta(func_ty: &wasmtime::component::types::ComponentFunc, export_idx: ComponentExportIndex) -> FuncCallMeta {
  let mut params_may_have_resource = false;
  let mut params_fixed = Some(0usize);
  for (_, ty) in func_ty.params() {
    if !params_may_have_resource && type_has_resource(&ty, 0) {
      params_may_have_resource = true;
    }
    params_fixed = params_fixed.and_then(|acc| type_fixed_bytes(&ty, 0).map(|n| acc.saturating_add(n)));
  }
  let mut results_may_have_resource = false;
  let mut results_fixed = Some(0usize);
  for ty in func_ty.results() {
    if !results_may_have_resource && type_has_resource(&ty, 0) {
      results_may_have_resource = true;
    }
    results_fixed = results_fixed.and_then(|acc| type_fixed_bytes(&ty, 0).map(|n| acc.saturating_add(n)));
  }
  FuncCallMeta { export_idx, params_may_have_resource, results_may_have_resource, params_fixed_bytes: params_fixed, results_fixed_bytes: results_fixed }
}

enum ExportProvider {
  Instance { dep_idx: usize, resources: Vec<String>, funcs: Vec<(String, FuncCallMeta)> },
  Func { dep_idx: usize, meta: FuncCallMeta },
}

impl ExportProvider {
  fn dep_idx(&self) -> usize {
    match self {
      Self::Instance { dep_idx, .. } | Self::Func { dep_idx, .. } => *dep_idx,
    }
  }
}

fn collect_dependency_providers(engine: &Engine, deps: &[WasmComponentDependency], compiled: &[WasmComponent]) -> wasmtime::Result<HashMap<String, ExportProvider>> {
  let mut providers: HashMap<String, ExportProvider> = HashMap::new();
  for (dep_idx, comp) in compiled.iter().enumerate() {
    for (export_name, item) in comp.component_type().exports(engine) {
      if export_name.starts_with("wasi:") || export_name.starts_with("cordis:") || export_name.starts_with("wasmcloud:") {
        return Err(wasmtime::Error::msg(format!("component dependency `{}` cannot export reserved host interface `{export_name}`", deps[dep_idx].name)));
      }
      let provider = match item.ty {
        ComponentItem::ComponentInstance(inst_ty) => {
          let Some(iface_idx) = comp.get_export_index(None, export_name) else {
            continue;
          };
          let (mut resources, mut funcs) = (Vec::new(), Vec::new());
          for (item_name, sub_item) in inst_ty.exports(engine) {
            match sub_item.ty {
              ComponentItem::ComponentFunc(ref fn_ty) => {
                if let Some(fn_idx) = comp.get_export_index(Some(&iface_idx), item_name) {
                  funcs.push((item_name.to_owned(), build_func_call_meta(fn_ty, fn_idx)));
                }
              }
              ComponentItem::Resource(_) => resources.push(item_name.to_owned()),
              _ => {}
            }
          }
          if funcs.is_empty() && resources.is_empty() {
            continue;
          }
          ExportProvider::Instance { dep_idx, resources, funcs }
        }
        ComponentItem::ComponentFunc(ref fn_ty) => {
          let Some(export_idx) = comp.get_export_index(None, export_name) else {
            continue;
          };
          ExportProvider::Func { dep_idx, meta: build_func_call_meta(fn_ty, export_idx) }
        }
        _ => continue,
      };
      if let Some(prev) = providers.insert(export_name.to_owned(), provider) {
        return Err(wasmtime::Error::msg(format!("duplicate component dependency provider for export `{export_name}`: both `{}` and `{}` export it", deps[prev.dep_idx()].name, deps[dep_idx].name)));
      }
    }
  }
  Ok(providers)
}

fn resolve_topo_order(
  engine: &Engine, root: &WasmComponent, deps: &[WasmComponentDependency], compiled: &[WasmComponent], providers: &HashMap<String, ExportProvider>,
) -> wasmtime::Result<Vec<usize>> {
  enum TopoStep {
    Enter { idx: usize, import_name: String },
    Exit(usize),
  }
  let mut state = vec![0u8; compiled.len()]; // 0 = unvisited, 1 = visiting, 2 = visited
  let mut order = Vec::new();
  let mut stack: Vec<TopoStep> = Vec::new();
  let root_imports: Vec<TopoStep> =
    root.component_type().imports(engine).filter_map(|(import_name, _)| providers.get(import_name).map(|p| TopoStep::Enter { idx: p.dep_idx(), import_name: import_name.to_owned() })).collect();
  stack.extend(root_imports.into_iter().rev());
  while let Some(step) = stack.pop() {
    match step {
      TopoStep::Exit(idx) => {
        if state[idx] == 1 {
          state[idx] = 2;
          order.push(idx);
        }
      }
      TopoStep::Enter { idx, import_name } => match state[idx] {
        1 => return Err(wasmtime::Error::msg(format!("cyclic component dependency detected involving `{}` (interface `{import_name}`)", deps[idx].name))),
        2 => continue,
        _ => {
          state[idx] = 1;
          stack.push(TopoStep::Exit(idx));
          let child_imports: Vec<TopoStep> = compiled[idx]
            .component_type()
            .imports(engine)
            .filter_map(|(child_import, _)| providers.get(child_import).map(|p| TopoStep::Enter { idx: p.dep_idx(), import_name: child_import.to_owned() }))
            .collect();
          stack.extend(child_imports.into_iter().rev());
        }
      },
    }
  }
  Ok(order)
}

type ForwardFut<'a> = Box<dyn Future<Output = wasmtime::Result<()>> + Send + 'a>;

const MAX_VAL_ESTIMATE_DEPTH: usize = 32;

fn depth_limit_err() -> wasmtime::Error {
  wasmtime::Error::msg(format!("composed dependency call value nesting depth exceeds maximum allowed ({MAX_VAL_ESTIMATE_DEPTH})"))
}

fn inspect_val(val: &Val, depth: usize, track_resource: bool) -> wasmtime::Result<(usize, bool)> {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return Err(depth_limit_err());
  }
  match val {
    Val::Bool(_) | Val::S8(_) | Val::U8(_) | Val::S16(_) | Val::U16(_) | Val::S32(_) | Val::U32(_) | Val::Float32(_) | Val::Char(_) => Ok((8, false)),
    Val::S64(_) | Val::U64(_) | Val::Float64(_) => Ok((16, false)),
    Val::Resource(_) => Ok((16, track_resource)),
    Val::String(s) | Val::Enum(s) => Ok((s.len(), false)),
    Val::Flags(fs) => Ok((fs.iter().map(String::len).fold(fs.len().saturating_mul(8), usize::saturating_add), false)),
    Val::List(items) | Val::Tuple(items) => {
      let mut total = items.len().saturating_mul(8);
      let mut has_res = false;
      for v in items {
        let (n, r) = inspect_val(v, depth + 1, track_resource && !has_res)?;
        total = total.saturating_add(n);
        has_res |= r;
      }
      Ok((total, has_res))
    }
    Val::Record(fields) => {
      let mut total = 0usize;
      let mut has_res = false;
      for (k, v) in fields {
        let (n, r) = inspect_val(v, depth + 1, track_resource && !has_res)?;
        total = total.saturating_add(k.len()).saturating_add(n);
        has_res |= r;
      }
      Ok((total, has_res))
    }
    Val::Variant(name, payload) => match payload.as_deref() {
      Some(v) => {
        let (n, r) = inspect_val(v, depth + 1, track_resource)?;
        Ok((name.len().saturating_add(n), r))
      }
      None => Ok((name.len(), false)),
    },
    Val::Option(inner) => match inner.as_deref() {
      Some(v) => inspect_val(v, depth + 1, track_resource),
      None => Ok((0, false)),
    },
    Val::Result(inner) => match inner {
      Ok(Some(v)) | Err(Some(v)) => inspect_val(v, depth + 1, track_resource),
      Ok(None) | Err(None) => Ok((0, false)),
    },
    _ => Ok((16, false)),
  }
}

fn inspect_vals(vals: &[Val], track_resource: bool) -> wasmtime::Result<(usize, bool)> {
  let mut total = 0usize;
  let mut has_res = false;
  for v in vals {
    let (n, r) = inspect_val(v, 0, track_resource && !has_res)?;
    total = total.saturating_add(n);
    has_res |= r;
  }
  Ok((total, has_res))
}

fn unwrap_composed_resource(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny) -> wasmtime::Result<ResourceAny> {
  if res.ty() != ResourceType::host::<ComposedResourceHandle>() {
    return Ok(res);
  }
  let owned = res.owned();
  let host_res = res.try_into_resource::<ComposedResourceHandle>(&mut *store)?;
  if owned { Ok(store.data_mut().wasi_table.delete(host_res)?.inner) } else { Ok(store.data().wasi_table.get(&host_res)?.inner) }
}

fn wrap_composed_resource(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny, owner_slot: usize) -> wasmtime::Result<ResourceAny> {
  if res.ty() == ResourceType::host::<ComposedResourceHandle>() {
    return Ok(res);
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  let reservation = store.data().host_heap_budget.try_reserve(64).ok_or_else(|| wasmtime::Error::msg("composed dependency resource host heap budget exceeded"))?;
  let host_res = store
    .data_mut()
    .wasi_table
    .push(ComposedResourceHandle {
      inner: res,
      owner_slot,
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      _reservation: reservation,
    })
    .map_err(|e| wasmtime::Error::msg(format!("WASI resource table limit exceeded: {e}")))?;
  ResourceAny::try_from_resource(host_res, store)
}

fn translate_resource_for_type(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny, expected: ResourceType, owner_slot: usize) -> wasmtime::Result<ResourceAny> {
  if res.ty() == expected {
    return Ok(res);
  }
  let composed_ty = ResourceType::host::<ComposedResourceHandle>();
  if res.ty() == composed_ty {
    unwrap_composed_resource(store, res)
  } else if expected == composed_ty {
    wrap_composed_resource(store, res, owner_slot)
  } else {
    Ok(res)
  }
}

fn translate_val_resources(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, val: &mut Val, ty: &Type, owner_slot: usize, depth: usize) -> wasmtime::Result<()> {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return Err(depth_limit_err());
  }
  match (val, ty) {
    (Val::Resource(res), Type::Own(expected) | Type::Borrow(expected)) => {
      *res = translate_resource_for_type(store, *res, *expected, owner_slot)?;
    }
    (Val::List(items), Type::List(list_ty)) => {
      let elem_ty = list_ty.ty();
      for v in items {
        translate_val_resources(store, v, &elem_ty, owner_slot, depth + 1)?;
      }
    }
    (Val::Tuple(items), Type::Tuple(tuple_ty)) => {
      for (v, elem_ty) in items.iter_mut().zip(tuple_ty.types()) {
        translate_val_resources(store, v, &elem_ty, owner_slot, depth + 1)?;
      }
    }
    (Val::Record(fields), Type::Record(rec_ty)) => {
      for ((_, v), field) in fields.iter_mut().zip(rec_ty.fields()) {
        translate_val_resources(store, v, &field.ty, owner_slot, depth + 1)?;
      }
    }
    (Val::Variant(name, Some(v)), Type::Variant(var_ty)) => {
      if let Some(case_ty) = var_ty.cases().find(|c| c.name == name.as_str()).and_then(|c| c.ty) {
        translate_val_resources(store, v, &case_ty, owner_slot, depth + 1)?;
      }
    }
    (Val::Option(Some(v)), Type::Option(opt_ty)) => {
      translate_val_resources(store, v, &opt_ty.ty(), owner_slot, depth + 1)?;
    }
    (Val::Result(Ok(Some(v))), Type::Result(res_ty)) => {
      if let Some(ok_ty) = res_ty.ok() {
        translate_val_resources(store, v, &ok_ty, owner_slot, depth + 1)?;
      }
    }
    (Val::Result(Err(Some(v))), Type::Result(res_ty)) => {
      if let Some(err_ty) = res_ty.err() {
        translate_val_resources(store, v, &err_ty, owner_slot, depth + 1)?;
      }
    }
    _ => {}
  }
  Ok(())
}

async fn drop_composed_inner(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, handle: ComposedResourceHandle) -> wasmtime::Result<()> {
  let tok = store.data_mut().enter_dep_scope_for_drop(handle.owner_slot)?;
  let res = handle.inner.resource_drop_async(&mut *store).await;
  store.data_mut().exit_dep_scope(tok);
  res
}

async fn drop_owned_resource_any(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny, owner_slot: Option<usize>) {
  if !res.owned() {
    return;
  }
  if res.ty() == ResourceType::host::<ComposedResourceHandle>() {
    if let Ok(host_res) = res.try_into_resource::<ComposedResourceHandle>(&mut *store)
      && let Ok(handle) = store.data_mut().wasi_table.delete(host_res)
    {
      let _ = drop_composed_inner(store, handle).await;
    }
  } else if let Some(slot) = owner_slot {
    if let Ok(tok) = store.data_mut().enter_dep_scope_for_drop(slot) {
      let _ = res.resource_drop_async(&mut *store).await;
      store.data_mut().exit_dep_scope(tok);
    }
  } else {
    let _ = res.resource_drop_async(&mut *store).await;
  }
}

async fn drop_owned_val_resources(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, vals: &[Val], owner_slot: Option<usize>) {
  let mut stack: Vec<&Val> = vals.iter().collect();
  while let Some(val) = stack.pop() {
    match val {
      Val::Resource(res) => drop_owned_resource_any(store, *res, owner_slot).await,
      Val::List(items) | Val::Tuple(items) => stack.extend(items.iter()),
      Val::Record(fields) => stack.extend(fields.iter().map(|(_, v)| v)),
      Val::Variant(_, Some(v)) | Val::Option(Some(v)) | Val::Result(Ok(Some(v)) | Err(Some(v))) => stack.push(v),
      _ => {}
    }
  }
}

async fn drop_borrowed_val_resources(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, vals: &[Val]) {
  let mut stack: Vec<&Val> = vals.iter().collect();
  while let Some(val) = stack.pop() {
    match val {
      Val::Resource(res) if !res.owned() => {
        let _ = res.resource_drop_async(&mut *store).await;
      }
      Val::List(items) | Val::Tuple(items) => stack.extend(items.iter()),
      Val::Record(fields) => stack.extend(fields.iter().map(|(_, v)| v)),
      Val::Variant(_, Some(v)) | Val::Option(Some(v)) | Val::Result(Ok(Some(v)) | Err(Some(v))) => stack.push(v),
      _ => {}
    }
  }
}

async fn drop_translated_owned_params(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, orig: &[Val], translated: &[Val], owner_slot: Option<usize>) {
  let mut stack: Vec<(&Val, &Val)> = orig.iter().zip(translated.iter()).collect();
  while let Some((o, t)) = stack.pop() {
    match (o, t) {
      (Val::Resource(orig_res), Val::Resource(cur_res)) if orig_res.owned() => drop_owned_resource_any(store, *cur_res, owner_slot).await,
      (Val::List(oi), Val::List(ti)) | (Val::Tuple(oi), Val::Tuple(ti)) => stack.extend(oi.iter().zip(ti.iter())),
      (Val::Record(of), Val::Record(tf)) => stack.extend(of.iter().zip(tf.iter()).map(|((_, ov), (_, tv))| (ov, tv))),
      (Val::Variant(_, Some(ov)), Val::Variant(_, Some(tv)))
      | (Val::Option(Some(ov)), Val::Option(Some(tv)))
      | (Val::Result(Ok(Some(ov))), Val::Result(Ok(Some(tv))))
      | (Val::Result(Err(Some(ov))), Val::Result(Err(Some(tv)))) => stack.push((ov, tv)),
      _ => {}
    }
  }
}

fn forward_dep_func(
  slot: usize, meta: FuncCallMeta,
) -> impl for<'a> Fn(wasmtime::StoreContextMut<'a, WasmStoreState>, wasmtime::component::types::ComponentFunc, &'a [Val], &'a mut [Val]) -> ForwardFut<'a> + Send + Sync + 'static {
  move |mut store, caller_ty, params, results| {
    Box::new(async move {
      let charge_res = match charge_host_call(&mut store, "component.dep.call") {
        Ok(Ok(())) => Ok(()),
        Ok(Err(msg)) => Err(wasmtime::Error::msg(msg)),
        Err(trap) => Err(trap),
      };
      if let Err(err) = charge_res {
        if meta.params_may_have_resource {
          drop_owned_val_resources(&mut store, params, None).await;
        }
        return Err(err);
      }
      let (params_bytes, has_param_resource) = if let Some(fixed) = meta.params_fixed_bytes {
        (fixed, meta.params_may_have_resource)
      } else {
        match inspect_vals(params, meta.params_may_have_resource) {
          Ok(pair) => pair,
          Err(err) => {
            if meta.params_may_have_resource {
              drop_owned_val_resources(&mut store, params, None).await;
            }
            return Err(err);
          }
        }
      };
      if let Err(msg) = store.data().check_payload_size(params_bytes) {
        if has_param_resource {
          drop_owned_val_resources(&mut store, params, None).await;
        }
        return Err(wasmtime::Error::msg(format!("composed dependency call params {msg}")));
      }
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      let Some(params_reservation) = store.data().host_heap_budget.try_reserve(params_bytes) else {
        if has_param_resource {
          drop_owned_val_resources(&mut store, params, None).await;
        }
        return Err(wasmtime::Error::msg("composed dependency call host heap budget exceeded"));
      };
      let Some(dep_inst) = store.data().dep_instances.get(slot).copied() else {
        if has_param_resource {
          drop_owned_val_resources(&mut store, params, None).await;
        }
        return Err(wasmtime::Error::msg("composed dependency instance slot is uninitialized"));
      };
      let Some(func) = dep_inst.get_func(&mut store, meta.export_idx) else {
        if has_param_resource {
          drop_owned_val_resources(&mut store, params, None).await;
        }
        return Err(wasmtime::Error::msg("composed dependency export function not found"));
      };
      let scope_token = match store.data_mut().enter_dep_scope(slot) {
        Ok(tok) => tok,
        Err(err) => {
          if has_param_resource {
            drop_owned_val_resources(&mut store, params, None).await;
          }
          return Err(err);
        }
      };
      let translated_opt = if has_param_resource {
        let mut translated = params.to_vec();
        let callee_ty = func.ty(&store);
        for (val, (_, param_ty)) in translated.iter_mut().zip(callee_ty.params()) {
          if let Err(err) = translate_val_resources(&mut store, val, &param_ty, slot, 0) {
            drop_translated_owned_params(&mut store, params, &translated, Some(slot)).await;
            store.data_mut().exit_dep_scope(scope_token);
            drop_borrowed_val_resources(&mut store, params).await;
            return Err(err);
          }
        }
        Some(translated)
      } else {
        None
      };
      let call_res = match translated_opt.as_deref() {
        Some(translated) => func.call_async(&mut store, translated, results).await,
        None => func.call_async(&mut store, params, results).await,
      };
      if let Err(err) = call_res {
        if let Some(translated) = translated_opt.as_deref() {
          drop_translated_owned_params(&mut store, params, translated, Some(slot)).await;
        }
        store.data_mut().exit_dep_scope(scope_token);
        if has_param_resource {
          drop_borrowed_val_resources(&mut store, params).await;
        }
        #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
        drop(params_reservation);
        return Err(err);
      }
      let (results_bytes, has_result_resource) = if let Some(fixed) = meta.results_fixed_bytes {
        (fixed, meta.results_may_have_resource)
      } else {
        match inspect_vals(results, meta.results_may_have_resource) {
          Ok(pair) => pair,
          Err(err) => {
            if meta.results_may_have_resource {
              drop_owned_val_resources(&mut store, results, Some(slot)).await;
            }
            store.data_mut().exit_dep_scope(scope_token);
            if has_param_resource {
              drop_borrowed_val_resources(&mut store, params).await;
            }
            return Err(err);
          }
        }
      };
      if has_result_resource {
        for (val, res_ty) in results.iter_mut().zip(caller_ty.results()) {
          if let Err(err) = translate_val_resources(&mut store, val, &res_ty, slot, 0) {
            drop_owned_val_resources(&mut store, results, Some(slot)).await;
            store.data_mut().exit_dep_scope(scope_token);
            if has_param_resource {
              drop_borrowed_val_resources(&mut store, params).await;
            }
            return Err(err);
          }
        }
      }
      store.data_mut().exit_dep_scope(scope_token);
      if has_param_resource {
        drop_borrowed_val_resources(&mut store, params).await;
      }
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      drop(params_reservation);
      if let Err(msg) = store.data().check_payload_size(results_bytes) {
        if has_result_resource {
          drop_owned_val_resources(&mut store, results, Some(slot)).await;
        }
        return Err(wasmtime::Error::msg(format!("composed dependency call results {msg}")));
      }
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      if results_bytes > 0 {
        let Some(res) = store.data().host_heap_budget.try_reserve(results_bytes) else {
          if has_result_resource {
            drop_owned_val_resources(&mut store, results, Some(slot)).await;
          }
          return Err(wasmtime::Error::msg("composed dependency call host heap budget exceeded"));
        };
        store.data_mut().retain_lowering_reservation(res);
      }
      Ok(())
    })
  }
}

fn bind_dependency_imports(
  engine: &Engine, base_linker: &Linker<WasmStoreState>, consumer: &WasmComponent, providers: &HashMap<String, ExportProvider>, slot_map: &HashMap<usize, usize>,
) -> wasmtime::Result<Linker<WasmStoreState>> {
  let mut linker = base_linker.clone();
  for (import_name, _) in consumer.component_type().imports(engine) {
    let Some(provider) = providers.get(import_name) else {
      continue;
    };
    let Some(&slot) = slot_map.get(&provider.dep_idx()) else {
      continue;
    };
    match provider {
      ExportProvider::Instance { resources, funcs, .. } => {
        let mut inst = linker.instance(import_name)?;
        for res_name in resources {
          inst.resource_async(res_name, ResourceType::host::<ComposedResourceHandle>(), |mut store, rep| {
            Box::new(async move {
              let handle = store.data_mut().wasi_table.delete(Resource::<ComposedResourceHandle>::new_own(rep))?;
              drop_composed_inner(&mut store, handle).await
            })
          })?;
        }
        for (fn_name, meta) in funcs {
          inst.func_new_async(fn_name, forward_dep_func(slot, *meta))?;
        }
      }
      ExportProvider::Func { meta, .. } => {
        linker.root().func_new_async(import_name, forward_dep_func(slot, *meta))?;
      }
    }
  }
  Ok(linker)
}

pub(super) fn compile_composed_pre(engine: &Engine, base_linker: &Linker<WasmStoreState>, root_bytes: &[u8], deps: &[WasmComponentDependency]) -> wasmtime::Result<PluginPre> {
  let root = WasmComponent::new(engine, root_bytes)?;
  if deps.is_empty() {
    return instantiate_plugin_pre(base_linker, &root);
  }
  let mut compiled_deps = Vec::with_capacity(deps.len());
  for dep in deps {
    validate_wasm_component_header(None, &dep.bytes).map_err(|e| wasmtime::Error::msg(format!("invalid dependency component `{}`: {e}", dep.name)))?;
    let comp = WasmComponent::new(engine, &dep.bytes).map_err(|e| wasmtime::Error::msg(format!("failed to compile dependency component `{}`: {e}", dep.name)))?;
    compiled_deps.push(comp);
  }
  let providers = collect_dependency_providers(engine, deps, &compiled_deps)?;
  let topo = resolve_topo_order(engine, &root, deps, &compiled_deps, &providers)?;
  if topo.is_empty() {
    return instantiate_plugin_pre(base_linker, &root);
  }
  let slot_map: HashMap<usize, usize> = topo.iter().enumerate().map(|(slot, &dep_idx)| (dep_idx, slot)).collect();
  let mut dep_pres: Vec<InstancePre<WasmStoreState>> = Vec::with_capacity(topo.len());
  for &dep_idx in &topo {
    let dep_linker = bind_dependency_imports(engine, base_linker, &compiled_deps[dep_idx], &providers, &slot_map)?;
    let dep_pre = dep_linker.instantiate_pre(&compiled_deps[dep_idx]).map_err(|e| wasmtime::Error::msg(format!("failed to link dependency component `{}`: {e}", deps[dep_idx].name)))?;
    dep_pres.push(dep_pre);
  }
  let root_linker = bind_dependency_imports(engine, base_linker, &root, &providers, &slot_map)?;
  let root_pre = instantiate_plugin_pre(&root_linker, &root)?;
  Ok(PluginPre::Composed { deps: dep_pres, dep_indices: topo, root: Box::new(root_pre) })
}
