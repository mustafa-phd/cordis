use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::{check_payload_len, drop_cloud_resource, lift_bounded_str, push_cloud_resource, reserve_host_heap, run_with_opt_timeout, secrets_wit},
};
use crate::stores::{SecretValue, SecretsError};
use cordis_integrity::pqc::Zeroizing;
use std::sync::Arc;
use wasmtime::component::{ComponentType, Linker, Lower, Resource, ResourceType, WasmStr};

const HOST_HEAP_BUDGET_ERR: &str = "wasmcloud:secrets host heap budget exceeded";
const NO_STORE_ERR: &str = "secrets store is not attached";

#[derive(ComponentType, Lower)]
#[component(variant)]
enum ZeroizingWitSecretValue {
  #[component(name = "string")]
  String(String),
  #[component(name = "binary")]
  Binary(Vec<u8>),
}

impl Drop for ZeroizingWitSecretValue {
  fn drop(&mut self) {
    match self {
      Self::String(s) => drop(Zeroizing::new(std::mem::take(s))),
      Self::Binary(b) => drop(Zeroizing::new(std::mem::take(b))),
    }
  }
}

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiSecretHandle {
  key: String,
  value: SecretValue,
  _reservation: HostHeapReservation,
}

impl Drop for WasiSecretHandle {
  fn drop(&mut self) {
    self.value.zeroize();
  }
}

fn map_secrets_err(err: SecretsError) -> secrets_wit::store::SecretsError {
  match err {
    SecretsError::Upstream(msg) => secrets_wit::store::SecretsError::Upstream(msg),
    SecretsError::Io(msg) => secrets_wit::store::SecretsError::Io(msg),
    SecretsError::NotFound => secrets_wit::store::SecretsError::NotFound,
  }
}

type SecretHandleResult = Result<Resource<WasiSecretHandle>, secrets_wit::store::SecretsError>;
type FetchSecretFuture<'a> = Box<dyn std::future::Future<Output = wasmtime::Result<(SecretHandleResult,)>> + Send + 'a>;

fn fetch_secret<'a>(mut store: wasmtime::StoreContextMut<'a, WasmStoreState>, metric: &'static str, key: WasmStr, field: Option<WasmStr>) -> FetchSecretFuture<'a> {
  use secrets_wit::store::SecretsError as WitErr;
  charge_async!(store, metric, WitErr::Io);
  let key_str = try_res_async!(try_trap_async!(lift_bounded_str(&store, &key, "secret key")).map_err(WitErr::Io));
  let field_str = match field {
    Some(f) => {
      let lifted = try_res_async!(try_trap_async!(lift_bounded_str(&store, &f, "secret field")).map_err(WitErr::Io));
      let total = key_str.len().saturating_add(lifted.len());
      try_res_async!(check_payload_len(store.data(), "secret key and field", total).map_err(WitErr::Io));
      Some(lifted)
    }
    None => None,
  };
  try_res_async!(store.data().caller_context.check_secret(&key_str).map_err(WitErr::Upstream));
  let Some(secrets_store) = store.data().secrets_store.clone() else {
    ready_ret!(Ok((Err(WitErr::Io(NO_STORE_ERR.to_owned())),)));
  };
  let caller = Arc::clone(&store.data().caller_context);
  let timeout = caller.limits.max_call_duration;
  Box::new(async move {
    let Some(res) = run_with_opt_timeout(timeout, secrets_store.get_opaque(&caller, &key_str, field_str.as_deref())).await else {
      return Ok((Err(WitErr::Io(format!("{metric} timed out after {}ms", timeout.map_or(0, |d| d.as_millis())))),));
    };
    let value = match res {
      Ok(v) => v,
      Err(err) => return Ok((Err(map_secrets_err(err)),)),
    };
    if let Err(err) = check_payload_len(store.data(), "secret value", value.byte_len()) {
      return Ok((Err(WitErr::Io(err)),));
    }
    let bytes = key_str.len().saturating_add(value.byte_len());
    let res = push_cloud_resource(store.data_mut(), bytes, HOST_HEAP_BUDGET_ERR, |_reservation| WasiSecretHandle { key: key_str, value, _reservation }).map_err(WitErr::Io);
    Ok((res,))
  })
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  {
    let mut inst = linker.instance("wasmcloud:secrets/store@0.1.0-draft")?;
    inst.resource("secret", ResourceType::host::<WasiSecretHandle>(), drop_cloud_resource::<WasiSecretHandle>)?;
    inst.func_wrap_async("get", |store, (key,): (WasmStr,)| fetch_secret(store, "wasmcloud:secrets/store@0.1.0-draft.get", key, None))?;
    inst.func_wrap_async("get-opaque", |store, (key, field): (WasmStr, Option<WasmStr>)| fetch_secret(store, "wasmcloud:secrets/store@0.1.0-draft.get-opaque", key, field))?;
  }
  {
    let mut inst = linker.instance("wasmcloud:secrets/reveal@0.1.0-draft")?;
    inst.func_wrap("reveal", |mut store, (secret,): (Resource<WasiSecretHandle>,)| {
      charge_trap!(store, "wasmcloud:secrets/reveal@0.1.0-draft.reveal");
      let (wit_val, reservation) = {
        let state = store.data();
        let handle = state.wasi_table.get(&secret)?;
        state.caller_context.check_secret_reveal(&handle.key).map_err(wasmtime::Error::msg)?;
        let len = handle.value.byte_len();
        check_payload_len(state, "secret value", len).map_err(wasmtime::Error::msg)?;
        let res = reserve_host_heap(state, len).map_err(wasmtime::Error::msg)?;
        let wit_val = match &handle.value {
          SecretValue::String(s) => ZeroizingWitSecretValue::String(s.clone()),
          SecretValue::Binary(b) => ZeroizingWitSecretValue::Binary(b.clone()),
        };
        if let Some(obs) = state.observer.as_ref() {
          obs.record_secret_reveal(state.plugin_name(), &handle.key);
        }
        (wit_val, res)
      };
      store.data_mut().retain_lowering_reservation(reservation);
      Ok((wit_val,))
    })?;
  }
  Ok(())
}
