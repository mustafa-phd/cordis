use super::{
  ErrorCode, HOST_HEAP_BUDGET_ERR, HeaderError, MAX_HTTP_HEADER_NAME_BYTES, MAX_HTTP_HEADER_VALUE_BYTES, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES,
  fields::{FieldsInner, FieldsStorage, WasiHttpFields, is_valid_authority, is_valid_path_with_query, validate_header_name, validate_header_value},
  lift::{BorrowedErrorCode, BorrowedMethod, BorrowedScheme, WasiHttpStreamError, format_borrowed_error_code},
  resources::{
    CapturedResponseError, ResponseOutparamTarget, WasiHttpFutureIncomingResponse, WasiHttpFutureTrailers, WasiHttpIncomingBody, WasiHttpIncomingRequest, WasiHttpIncomingResponse,
    WasiHttpOutgoingBody, WasiHttpOutgoingRequest, WasiHttpOutgoingResponse, WasiHttpRequestOptions, WasiHttpResponseOutparam,
  },
  wasi,
};
use crate::runtime::store::{HostHeapBudget, HostHeapReservation, WasmStoreState, charge_host_call};
use wasmtime::component::{Linker, Resource, ResourceType, WasmList, WasmStr};

macro_rules! wasi_http_resources {
  ($inst:expr; $($name:literal => $ty:ty),+ $(,)?) => {
    $($inst.resource($name, ResourceType::host::<$ty>(), |mut store, rep| {
      let _ = store.data_mut().delete_http::<$ty>(Resource::new_own(rep))?;
      Ok(())
    })?;)+
  };
}

#[inline]
fn charge_http(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, name: &str) -> wasmtime::Result<()> {
  if let Err(e) = charge_host_call(store, name)? {
    return Err(wasmtime::Error::msg(e));
  }
  Ok(())
}

macro_rules! wasi_http_fn {
  ($inst:expr, $iface:literal; $(
    trap $wit:literal => |$s:ident $(, $a:ident : $t:ty)*| $body:expr;
  )+) => {
    $($inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
      charge_http(&mut store, concat!($iface, ".", $wit))?;
      let $s = store.data_mut();
      Ok(($body?,))
    })?;)+
  };
  (method $inst:expr, $res:literal, $wit:literal => |$s:ident $(, $a:ident : $t:ty)*| $body:expr) => {
    $inst.func_wrap(concat!("[method]", $res, ".", $wit), |mut store, ($($a,)*): ($($t,)*)| {
      charge_http(&mut store, concat!("wasi:http/types.[method]", $res, ".", $wit))?;
      let $s = store.data_mut();
      Ok(($body?,))
    })?;
  };
  (err_code_pair $inst:expr, $iface:literal, $wit:literal => |$s:ident, $a:ident : $ta:ty, $b:ident : $tb:ty| $body:expr) => {
    $inst.func_wrap($wit, |mut store, ($a, $b): ($ta, $tb)| {
      if charge_host_call(&mut store, concat!($iface, ".", $wit))?.is_err() {
        let _ = store.data_mut().delete_http($a);
        if let Some(opt) = $b { let _ = store.data_mut().delete_http(opt); }
        return Ok((Err(ErrorCode::HttpRequestDenied),));
      }
      let $s = store.data_mut();
      Ok(($body?,))
    })?;
  };
}

macro_rules! wasi_http_field_ops {
  ($inst:expr, $res:literal, $rty:ty; $($op:tt)+) => {
    wasi_http_field_ops!(@items $inst, $res, $rty; $($op)+);
  };
  (@items $inst:expr, $res:literal, $rty:ty;) => {};
  (@items $inst:expr, $res:literal, $rty:ty; clone $wit:literal => $field:ident; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&this)?.$field.clone()));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; copy $wit:literal => $field:ident; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&this)?.$field));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; set $wit:literal => $field:ident : $vty:ty; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>, v: $vty| { s.wasi_table.get_mut(&this)?.$field = v; Ok::<_, wasmtime::Error>(Ok::<(), ()>(())) });
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; headers; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, "headers" => |s, this: Resource<$rty>| s.share_headers_of(&this, |r| &mut r.headers));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; consume; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, "consume" => |s, this: Resource<$rty>| s.consume_body_of(&this, |r| &mut r.body));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; call $wit:literal => $meth:ident ($($a:ident : $t:ty),*); $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty> $(, $a : $t)*| s.$meth(this $(, $a)*));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; call_ref $wit:literal => $meth:ident ($($a:ident : $t:ty),*); $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty> $(, $a : $t)*| s.$meth(&this $(, $a)*));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
}

fn is_wasi_http_incoming_handler_iface(name: &str) -> bool {
  name == "wasi:http/incoming-handler" || name.strip_prefix("wasi:http/incoming-handler@0.2.").is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
}

pub(in super::super) fn find_incoming_handler_export(engine: &wasmtime::Engine, component: &wasmtime::component::Component) -> Option<(String, wasmtime::component::ComponentExportIndex)> {
  component.component_type().exports(engine).find_map(|(name, _)| {
    if !is_wasi_http_incoming_handler_iface(name) {
      return None;
    }
    let iface_idx = component.get_export_index(None, name)?;
    let handle_idx = component.get_export_index(Some(&iface_idx), "handle")?;
    Some((name.to_owned(), handle_idx))
  })
}

pub(in super::super) struct WasiHttpProxyPre {
  instance_pre: wasmtime::component::InstancePre<WasmStoreState>,
  handle_index: wasmtime::component::ComponentExportIndex,
}

impl WasiHttpProxyPre {
  pub(in super::super) fn new(instance_pre: wasmtime::component::InstancePre<WasmStoreState>, handle_index: wasmtime::component::ComponentExportIndex) -> Self {
    Self { instance_pre, handle_index }
  }
  pub(in super::super) async fn instantiate_async(&self, store: &mut wasmtime::Store<WasmStoreState>) -> wasmtime::Result<WasiHttpProxy> {
    let instance = self.instance_pre.instantiate_async(&mut *store).await?;
    Ok(WasiHttpProxy { handle: instance.get_typed_func::<(Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>), ()>(&mut *store, &self.handle_index)? })
  }
}

pub(in super::super) struct WasiHttpProxy {
  handle: wasmtime::component::TypedFunc<(Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>), ()>,
}

impl WasiHttpProxy {
  pub(in super::super) async fn call_handle(
    &self, store: &mut wasmtime::Store<WasmStoreState>, req: Resource<WasiHttpIncomingRequest>, out: Resource<WasiHttpResponseOutparam>,
  ) -> wasmtime::Result<()> {
    self.handle.call_async(store, (req, out)).await
  }
}

pub(super) type CollectedResponseHeaders = (Vec<(String, Vec<u8>)>, HostHeapReservation);

pub(super) fn collect_response_headers<'a>(iter: impl IntoIterator<Item = (&'a str, &'a [u8])>, budget: &HostHeapBudget) -> Result<CollectedResponseHeaders, ErrorCode> {
  let mut headers_reservation = budget.empty_reservation();
  let mut headers = Vec::new();
  let mut total_header_bytes = 0usize;
  for (k, v) in iter {
    let add = k.len().saturating_add(v.len());
    if k.len() > MAX_HTTP_HEADER_NAME_BYTES || v.len() > MAX_HTTP_HEADER_VALUE_BYTES {
      let field_name = if k.len() <= MAX_HTTP_HEADER_NAME_BYTES { Some(k.to_owned()) } else { Some(k.chars().take(MAX_HTTP_HEADER_NAME_BYTES).collect()) };
      return Err(ErrorCode::HttpResponseHeaderSize(wasi::http::types::FieldSizePayload { field_name, field_size: Some(add.min(u32::MAX as usize) as u32) }));
    }
    let next_total = total_header_bytes.saturating_add(add);
    if headers.len() >= MAX_HTTP_HEADERS || next_total > MAX_HTTP_TOTAL_HEADER_BYTES {
      return Err(ErrorCode::HttpResponseHeaderSectionSize(Some(next_total.min(u32::MAX as usize) as u32)));
    }
    if !headers_reservation.try_grow(add) {
      return Err(ErrorCode::InternalError(Some(HOST_HEAP_BUDGET_ERR.to_owned())));
    }
    total_header_bytes = next_total;
    headers.push((k.to_owned(), v.to_vec()));
  }
  Ok((headers, headers_reservation))
}

pub(in super::super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  {
    let mut inst = linker.instance("wasi:http/types@0.2.12")?;
    wasi_http_resources!(inst;
      "fields" => WasiHttpFields, "incoming-request" => WasiHttpIncomingRequest, "outgoing-request" => WasiHttpOutgoingRequest, "request-options" => WasiHttpRequestOptions,
      "response-outparam" => WasiHttpResponseOutparam, "incoming-response" => WasiHttpIncomingResponse, "incoming-body" => WasiHttpIncomingBody, "future-trailers" => WasiHttpFutureTrailers,
      "outgoing-response" => WasiHttpOutgoingResponse, "outgoing-body" => WasiHttpOutgoingBody, "future-incoming-response" => WasiHttpFutureIncomingResponse,
    );
    wasi_http_fn!(inst, "wasi:http/types";
      trap "[constructor]outgoing-request" => |s, headers: Resource<WasiHttpFields>| s.http_outgoing_request_new(headers);
      trap "[constructor]request-options" => |s| s.push_http(WasiHttpRequestOptions::default());
      trap "[static]incoming-body.finish" => |s, this: Resource<WasiHttpIncomingBody>| s.http_incoming_body_finish(this);
      trap "[constructor]outgoing-response" => |s, headers: Resource<WasiHttpFields>| s.http_outgoing_response_new(headers);
      trap "http-error-code" => |s, err: Resource<wasmtime_wasi::p2::IoError>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&err)?.downcast_ref::<WasiHttpStreamError>().map(|e| e.0.clone()));
      trap "[constructor]fields" => |s| { let f = WasiHttpFields::new_mutable(s.wasi_http_tasks.budget()); s.push_http(f) };
      trap "[method]fields.entries" => |s, self_: Resource<WasiHttpFields>| s.wasi_table.get(&self_)?.snapshot(s.wasi_http_tasks.budget());
      trap "[method]fields.clone" => |s, self_: Resource<WasiHttpFields>| { let c = s.wasi_table.get(&self_)?.clone_mutable(s.wasi_http_tasks.budget())?; s.push_http(c) };
    );
    wasi_http_fn!(
      err_code_pair inst, "wasi:http/types", "[static]outgoing-body.finish" =>
      |s, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>| s.http_outgoing_body_finish(this, trailers)
    );
    inst.func_wrap("[static]response-outparam.set", |mut store, (param, response): (Resource<WasiHttpResponseOutparam>, Result<Resource<WasiHttpOutgoingResponse>, BorrowedErrorCode>)| {
      charge_http(&mut store, "wasi:http/types.[static]response-outparam.set")?;
      let Some(target) = store.data_mut().delete_http(param)?.target.take() else {
        return Ok(());
      };
      let result = match response {
        Ok(resp_res) => Ok(store.data_mut().capture_outgoing_response(resp_res)?),
        Err(code) => {
          let (is_incomplete, message) = (matches!(code, BorrowedErrorCode::HttpResponseIncomplete), format_borrowed_error_code(&store, code)?);
          let _reservation = store.data().wasi_http_tasks.budget().try_reserve(message.len()).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
          Err(CapturedResponseError { message, is_incomplete, _reservation })
        }
      };
      match target {
        ResponseOutparamTarget::Buffered => store.data_mut().wasi_http_tasks.buffered_response = Some(result),
        ResponseOutparamTarget::Streaming(slot) => slot.set(result),
      }
      Ok(())
    })?;
    inst.func_wrap("[static]fields.from-list", |mut store, (entries,): (WasmList<(WasmStr, WasmList<u8>)>,)| {
      charge_http(&mut store, "wasi:http/types.[static]fields.from-list")?;
      FieldsInner::check_header_limits(entries.len(), 0)?;
      let budget = store.data().wasi_http_tasks.budget().clone();
      let mut inner = FieldsInner::with_capacity(entries.len(), &budget);
      for i in 0..entries.len() {
        let Some(item) = entries.get(&mut store, i) else {
          break;
        };
        let (k, v) = item?;
        let v_slice = v.as_le_slice(&store);
        if let Err(e) = validate_header_value(v_slice)? {
          return Ok((Err(e),));
        }
        let k_str = k.to_str(&store)?;
        if let Err(e) = inner.append_borrowed(&k_str, v_slice)? {
          return Ok((Err(e),));
        }
      }
      Ok((Ok(store.data_mut().push_http(WasiHttpFields::from_sanitized_owned(inner))?),))
    })?;
    enum LowerName {
      Stack { buf: [u8; 128], len: usize },
      Heap(String),
    }
    impl LowerName {
      #[inline]
      fn from_str_lower(s: &str) -> Self {
        let bytes = s.as_bytes();
        if bytes.len() <= 128 {
          let mut buf = [0u8; 128];
          for (dst, &b) in buf.iter_mut().zip(bytes) {
            *dst = b.to_ascii_lowercase();
          }
          Self::Stack { buf, len: bytes.len() }
        } else {
          Self::Heap(s.to_ascii_lowercase())
        }
      }
      #[inline]
      fn as_str(&self) -> &str {
        match self {
          Self::Stack { buf, len } => core::str::from_utf8(&buf[..*len]).expect("validated ASCII header name"),
          Self::Heap(s) => s.as_str(),
        }
      }
      #[inline]
      fn into_string(self) -> String {
        match self {
          Self::Stack { buf, len } => core::str::from_utf8(&buf[..len]).expect("validated ASCII header name").to_owned(),
          Self::Heap(s) => s,
        }
      }
    }
    fn check_mutable_field_name(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, self_: &Resource<WasiHttpFields>, name: &WasmStr) -> wasmtime::Result<Result<LowerName, HeaderError>> {
      let f = store.data().wasi_table.get(self_)?;
      if !f.mutable || !matches!(f.storage, FieldsStorage::Owned(_)) {
        return Ok(Err(HeaderError::Immutable));
      }
      let k_str = name.to_str(store)?;
      if let Err(e) = validate_header_name(&k_str) {
        return Ok(Err(e));
      }
      Ok(Ok(LowerName::from_str_lower(&k_str)))
    }
    inst.func_wrap("[method]fields.get", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
      charge_http(&mut store, "wasi:http/types.[method]fields.get")?;
      let name_str = name.to_str(&store)?;
      if name_str.len() > crate::wire::services::http::MAX_HTTP_HEADER_NAME_BYTES {
        return Ok((Vec::new(),));
      }
      Ok((store.data().wasi_table.get(&self_)?.inner().get(&name_str),))
    })?;
    inst.func_wrap("[method]fields.has", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
      charge_http(&mut store, "wasi:http/types.[method]fields.has")?;
      let name_str = name.to_str(&store)?;
      if name_str.len() > crate::wire::services::http::MAX_HTTP_HEADER_NAME_BYTES {
        return Ok((false,));
      }
      Ok((store.data().wasi_table.get(&self_)?.inner().has(&name_str),))
    })?;
    inst.func_wrap("[method]fields.delete", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
      charge_http(&mut store, "wasi:http/types.[method]fields.delete")?;
      let lower = match check_mutable_field_name(&store, &self_, &name)? {
        Ok(k) => k,
        Err(e) => return Ok((Err(e),)),
      };
      Ok((store.data_mut().mutate_fields(&self_, |g| {
        g.delete_validated_lower(lower.as_str());
        Ok(Ok(()))
      })?,))
    })?;
    inst.func_wrap("[method]fields.append", |mut store, (self_, name, value): (Resource<WasiHttpFields>, WasmStr, WasmList<u8>)| {
      charge_http(&mut store, "wasi:http/types.[method]fields.append")?;
      {
        let f = store.data().wasi_table.get(&self_)?;
        if !f.mutable || !matches!(f.storage, FieldsStorage::Owned(_)) {
          return Ok((Err(HeaderError::Immutable),));
        }
        if let Err(e) = validate_header_value(value.as_le_slice(&store))? {
          return Ok((Err(e),));
        }
      }
      let k_lower = match check_mutable_field_name(&store, &self_, &name)? {
        Ok(k) => k,
        Err(e) => return Ok((Err(e),)),
      };
      let (add, delta_res, v_owned) = {
        let v_slice = value.as_le_slice(&store);
        if let Err(e) = validate_header_value(v_slice)? {
          return Ok((Err(e),));
        }
        let f = store.data().wasi_table.get(&self_)?;
        let (add, delta_res) = f.inner().prepare_append_validated_lower(k_lower.as_str().len(), v_slice.len(), store.data().wasi_http_tasks.budget())?;
        (add, delta_res, v_slice.to_vec())
      };
      Ok((store.data_mut().mutate_fields(&self_, |g| {
        g.push_reserved_lower(k_lower.into_string(), v_owned, add, delta_res);
        Ok(Ok(()))
      })?,))
    })?;
    inst.func_wrap("[method]fields.set", |mut store, (self_, name, value): (Resource<WasiHttpFields>, WasmStr, WasmList<WasmList<u8>>)| {
      charge_http(&mut store, "wasi:http/types.[method]fields.set")?;
      let count = value.len();
      FieldsInner::check_header_limits(count, 0)?;
      let k_lower = match check_mutable_field_name(&store, &self_, &name)? {
        Ok(k) => k,
        Err(e) => return Ok((Err(e),)),
      };
      if count == 0 {
        return Ok((store.data_mut().mutate_fields(&self_, |g| {
          g.delete_validated_lower(k_lower.as_str());
          Ok(Ok(()))
        })?,));
      }
      let key_len = k_lower.as_str().len();
      let mut added_bytes = 0usize;
      let mut values_owned = Vec::with_capacity(count);
      for i in 0..count {
        let Some(item) = value.get(&mut store, i) else {
          break;
        };
        let v = item?;
        let v_slice = v.as_le_slice(&store);
        if let Err(e) = validate_header_value(v_slice)? {
          return Ok((Err(e),));
        }
        added_bytes = added_bytes.checked_add(key_len.saturating_add(v_slice.len())).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
        FieldsInner::check_header_limits(count, added_bytes)?;
        values_owned.push(v_slice.to_vec());
      }
      let delta_res = {
        let f = store.data().wasi_table.get(&self_)?;
        f.inner().prepare_set_validated_lower(k_lower.as_str(), values_owned.len(), added_bytes, store.data().wasi_http_tasks.budget())?
      };
      Ok((store.data_mut().mutate_fields(&self_, |g| {
        g.set_validated_lower(k_lower.into_string(), values_owned, added_bytes, delta_res);
        Ok(Ok(()))
      })?,))
    })?;
    wasi_http_field_ops!(inst, "incoming-request", WasiHttpIncomingRequest;
      clone "method" => method; clone "path-with-query" => path_with_query; clone "scheme" => scheme; clone "authority" => authority; headers; consume;
    );
    type LiftFn<A, V> = fn(&wasmtime::StoreContextMut<'_, WasmStoreState>, A) -> wasmtime::Result<Result<V, ()>>;
    fn wrap_outgoing_req_setter<A: wasmtime::component::ComponentType + wasmtime::component::Lift + 'static, V: 'static>(
      inst: &mut wasmtime::component::LinkerInstance<'_, WasmStoreState>, wit: &'static str, metric: &'static str, convert: LiftFn<A, V>,
      apply: fn(&mut WasiHttpOutgoingRequest, V) -> wasmtime::Result<()>,
    ) -> wasmtime::Result<()> {
      inst.func_wrap(wit, move |mut store, (self_, val): (Resource<WasiHttpOutgoingRequest>, A)| {
        charge_http(&mut store, metric)?;
        let Ok(owned) = convert(&store, val)? else {
          return Ok((Err(()),));
        };
        apply(store.data_mut().wasi_table.get_mut(&self_)?, owned)?;
        Ok((Ok(()),))
      })
    }
    fn lift_opt_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, val: Option<WasmStr>, validate: fn(&str) -> bool) -> wasmtime::Result<Result<Option<String>, ()>> {
      let Some(s) = val else {
        return Ok(Ok(None));
      };
      let s_str = s.to_str(store)?;
      if !validate(&s_str) {
        return Ok(Err(()));
      }
      Ok(Ok(Some(s_str.into_owned())))
    }
    wrap_outgoing_req_setter(
      &mut inst,
      "[method]outgoing-request.set-path-with-query",
      "wasi:http/types.[method]outgoing-request.set-path-with-query",
      |s, v| lift_opt_str(s, v, is_valid_path_with_query),
      WasiHttpOutgoingRequest::apply_path_with_query,
    )?;
    wrap_outgoing_req_setter(
      &mut inst,
      "[method]outgoing-request.set-authority",
      "wasi:http/types.[method]outgoing-request.set-authority",
      |s, v| lift_opt_str(s, v, is_valid_authority),
      WasiHttpOutgoingRequest::apply_authority,
    )?;
    wrap_outgoing_req_setter(
      &mut inst,
      "[method]outgoing-request.set-method",
      "wasi:http/types.[method]outgoing-request.set-method",
      |s, m: BorrowedMethod| m.into_method(s),
      WasiHttpOutgoingRequest::apply_method,
    )?;
    wrap_outgoing_req_setter(
      &mut inst,
      "[method]outgoing-request.set-scheme",
      "wasi:http/types.[method]outgoing-request.set-scheme",
      |s, sc: Option<BorrowedScheme>| Ok(sc.map(|x| x.into_scheme(s)).transpose()?.transpose()),
      WasiHttpOutgoingRequest::apply_scheme,
    )?;
    wasi_http_field_ops!(inst, "outgoing-request", WasiHttpOutgoingRequest;
      call_ref "body" => http_outgoing_request_body(); clone "method" => method; clone "path-with-query" => path_with_query; clone "scheme" => scheme; clone "authority" => authority; headers;
    );
    wasi_http_field_ops!(inst, "request-options", WasiHttpRequestOptions;
      copy "connect-timeout" => connect_timeout; set "set-connect-timeout" => connect_timeout: Option<u64>;
      copy "first-byte-timeout" => first_byte_timeout; set "set-first-byte-timeout" => first_byte_timeout: Option<u64>;
      copy "between-bytes-timeout" => between_bytes_timeout; set "set-between-bytes-timeout" => between_bytes_timeout: Option<u64>;
    );
    wasi_http_field_ops!(inst, "incoming-response", WasiHttpIncomingResponse; copy "status" => status; headers; consume;);
    wasi_http_field_ops!(inst, "incoming-body", WasiHttpIncomingBody; call_ref "stream" => http_incoming_body_stream(););
    wasi_http_field_ops!(inst, "future-trailers", WasiHttpFutureTrailers; call "subscribe" => subscribe_http(); call_ref "get" => http_future_trailers_get(););
    wasi_http_field_ops!(inst, "outgoing-response", WasiHttpOutgoingResponse;
      copy "status-code" => status_code; call_ref "set-status-code" => http_outgoing_response_set_status_code(s: u16); headers; call_ref "body" => http_outgoing_response_body();
    );
    wasi_http_field_ops!(inst, "outgoing-body", WasiHttpOutgoingBody; call_ref "write" => http_outgoing_body_write(););
    wasi_http_field_ops!(inst, "future-incoming-response", WasiHttpFutureIncomingResponse; call "subscribe" => subscribe_http(); call_ref "get" => http_future_incoming_response_get(););
  }
  {
    let mut inst = linker.instance("wasi:http/outgoing-handler@0.2.12")?;
    wasi_http_fn!(
      err_code_pair inst, "wasi:http/outgoing-handler", "handle" =>
      |s, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>| s.http_outgoing_handle(request, options)
    );
  }
  Ok(())
}
