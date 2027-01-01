use super::{
  engine::{instantiate_plugin_pre, validate_wasm_component_header},
  handle::PluginPre,
  store::{WasmStoreState, charge_host_call},
};
use crate::signature::{DsseEnvelope, WasmSignedEnvelope};
use cordis_integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use std::{collections::HashMap, sync::Arc};
use wasmtime::{
  Engine,
  component::{Component as WasmComponent, ComponentExportIndex, InstancePre, Linker, Resource, ResourceAny, ResourceType, Val, types::ComponentItem},
};

struct ComposedResourceHandle {
  inner: ResourceAny,
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  _reservation: super::store::HostHeapReservation,
}

/// A local or configured WASM component whose exported WIT interfaces can be imported
/// by another component compiled and instantiated in the same runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmComponentDependency {
  pub name: String,
  pub bytes: Arc<[u8]>,
  pub envelope: Option<WasmSignedEnvelope>,
  pub provenance: Option<DsseEnvelope>,
  pub expected_blake3: Option<String>,
  pub manifest_digest: Option<Blake3Hash>,
}

impl WasmComponentDependency {
  pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
    Self { name: name.into(), bytes: Arc::from(bytes.into()), envelope: None, provenance: None, expected_blake3: None, manifest_digest: None }
  }

  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_provenance(provenance: DsseEnvelope) => provenance = Some(provenance);
    with_expected_blake3(expected: impl Into<String>) => expected_blake3 = Some(expected.into());
    with_manifest_digest(digest: Blake3Hash) => manifest_digest = Some(digest);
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

enum ExportProvider {
  Instance { dep_idx: usize, resources: Vec<String>, funcs: Vec<(String, ComponentExportIndex)> },
  Func { dep_idx: usize, export_idx: ComponentExportIndex },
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
              ComponentItem::ComponentFunc(_) => {
                if let Some(fn_idx) = comp.get_export_index(Some(&iface_idx), item_name) {
                  funcs.push((item_name.to_owned(), fn_idx));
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
        ComponentItem::ComponentFunc(_) => {
          let Some(export_idx) = comp.get_export_index(None, export_name) else {
            continue;
          };
          ExportProvider::Func { dep_idx, export_idx }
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

fn estimate_val_bytes(val: &Val, depth: usize) -> usize {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return 64;
  }
  match val {
    Val::Bool(_) | Val::S8(_) | Val::U8(_) | Val::S16(_) | Val::U16(_) | Val::S32(_) | Val::U32(_) | Val::Float32(_) | Val::Char(_) => 8,
    Val::S64(_) | Val::U64(_) | Val::Float64(_) | Val::Resource(_) => 16,
    Val::String(s) => s.len(),
    Val::Enum(s) => s.len(),
    Val::Flags(fs) => fs.iter().map(String::len).fold(fs.len().saturating_mul(8), usize::saturating_add),
    Val::List(items) | Val::Tuple(items) => items.iter().map(|v| estimate_val_bytes(v, depth + 1)).fold(items.len().saturating_mul(8), usize::saturating_add),
    Val::Record(fields) => fields.iter().map(|(k, v)| k.len().saturating_add(estimate_val_bytes(v, depth + 1))).fold(0usize, usize::saturating_add),
    Val::Variant(name, payload) => name.len().saturating_add(payload.as_deref().map_or(0, |v| estimate_val_bytes(v, depth + 1))),
    Val::Option(inner) => inner.as_deref().map_or(0, |v| estimate_val_bytes(v, depth + 1)),
    Val::Result(inner) => match inner {
      Ok(Some(v)) | Err(Some(v)) => estimate_val_bytes(v, depth + 1),
      Ok(None) | Err(None) => 0,
    },
    _ => 16,
  }
}

fn estimate_vals_bytes(vals: &[Val]) -> usize {
  vals.iter().map(|v| estimate_val_bytes(v, 0)).fold(0usize, usize::saturating_add)
}

fn val_has_resource(val: &Val, depth: usize) -> bool {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return false;
  }
  match val {
    Val::Resource(_) => true,
    Val::List(items) | Val::Tuple(items) => items.iter().any(|v| val_has_resource(v, depth + 1)),
    Val::Record(fields) => fields.iter().any(|(_, v)| val_has_resource(v, depth + 1)),
    Val::Variant(_, Some(v)) | Val::Option(Some(v)) | Val::Result(Ok(Some(v)) | Err(Some(v))) => val_has_resource(v, depth + 1),
    _ => false,
  }
}

fn map_val_resources(val: &mut Val, depth: usize, f: &mut impl FnMut(ResourceAny) -> wasmtime::Result<ResourceAny>) -> wasmtime::Result<()> {
  if depth >= MAX_VAL_ESTIMATE_DEPTH {
    return Ok(());
  }
  match val {
    Val::Resource(res) => *res = f(*res)?,
    Val::List(items) | Val::Tuple(items) => {
      for v in items {
        map_val_resources(v, depth + 1, f)?;
      }
    }
    Val::Record(fields) => {
      for (_, v) in fields {
        map_val_resources(v, depth + 1, f)?;
      }
    }
    Val::Variant(_, Some(v)) | Val::Option(Some(v)) | Val::Result(Ok(Some(v)) | Err(Some(v))) => map_val_resources(v, depth + 1, f)?,
    _ => {}
  }
  Ok(())
}

fn unwrap_composed_resource(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny) -> wasmtime::Result<ResourceAny> {
  if res.ty() != ResourceType::host::<ComposedResourceHandle>() {
    return Ok(res);
  }
  let owned = res.owned();
  let host_res = res.try_into_resource::<ComposedResourceHandle>(&mut *store)?;
  if owned { Ok(store.data_mut().wasi_table.delete(host_res)?.inner) } else { Ok(store.data().wasi_table.get(&host_res)?.inner) }
}

fn wrap_composed_resource(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, res: ResourceAny) -> wasmtime::Result<ResourceAny> {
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
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      _reservation: reservation,
    })
    .map_err(|e| wasmtime::Error::msg(format!("WASI resource table limit exceeded: {e}")))?;
  ResourceAny::try_from_resource(host_res, store)
}

fn forward_dep_func(
  slot: usize, export_idx: ComponentExportIndex,
) -> impl for<'a> Fn(wasmtime::StoreContextMut<'a, WasmStoreState>, wasmtime::component::types::ComponentFunc, &'a [Val], &'a mut [Val]) -> ForwardFut<'a> + Send + Sync + 'static {
  move |mut store, _ty, params, results| {
    if let Err(err) = match charge_host_call(&mut store, "component.dep.call") {
      Ok(Ok(())) => Ok(()),
      Ok(Err(msg)) => Err(wasmtime::Error::msg(msg)),
      Err(trap) => Err(trap),
    } {
      return Box::new(std::future::ready(Err(err)));
    }
    let params_bytes = estimate_vals_bytes(params);
    if let Err(msg) = store.data().check_payload_size(params_bytes) {
      return Box::new(std::future::ready(Err(wasmtime::Error::msg(format!("composed dependency call params {msg}")))));
    }
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    let Some(params_reservation) = store.data().host_heap_budget.try_reserve(params_bytes) else {
      return Box::new(std::future::ready(Err(wasmtime::Error::msg("composed dependency call host heap budget exceeded"))));
    };
    let Some(dep_inst) = store.data().dep_instances.get(slot).copied() else {
      return Box::new(std::future::ready(Err(wasmtime::Error::msg("composed dependency instance slot is uninitialized"))));
    };
    Box::new(async move {
      let func = dep_inst.get_func(&mut store, export_idx).ok_or_else(|| wasmtime::Error::msg("composed dependency export function not found"))?;
      let call_res = if params.iter().any(|v| val_has_resource(v, 0)) {
        let mut translated = params.to_vec();
        for val in &mut translated {
          map_val_resources(val, 0, &mut |r| unwrap_composed_resource(&mut store, r))?;
        }
        func.call_async(&mut store, &translated, results).await
      } else {
        func.call_async(&mut store, params, results).await
      };
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      drop(params_reservation);
      call_res?;
      for val in results.iter_mut() {
        if val_has_resource(val, 0) {
          map_val_resources(val, 0, &mut |r| wrap_composed_resource(&mut store, r))?;
        }
      }
      let results_bytes = estimate_vals_bytes(results);
      if let Err(msg) = store.data().check_payload_size(results_bytes) {
        return Err(wasmtime::Error::msg(format!("composed dependency call results {msg}")));
      }
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      if results_bytes > 0 {
        let res = store.data().host_heap_budget.try_reserve(results_bytes).ok_or_else(|| wasmtime::Error::msg("composed dependency call host heap budget exceeded"))?;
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
              handle.inner.resource_drop_async(&mut store).await
            })
          })?;
        }
        for (fn_name, export_idx) in funcs {
          inst.func_new_async(fn_name, forward_dep_func(slot, *export_idx))?;
        }
      }
      ExportProvider::Func { export_idx, .. } => {
        linker.root().func_new_async(import_name, forward_dep_func(slot, *export_idx))?;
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
  Ok(PluginPre::Composed { deps: dep_pres, root: Box::new(root_pre) })
}
