use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::{
    add_bounded_pair_payload, check_payload_len as check_cloud_payload_len, drop_cloud_resource, messaging_wit, push_cloud_resource, reserve_host_heap, run_with_opt_timeout, spawn_drop_cleanup,
  },
};
use crate::stores::{
  BrokerMessage, BrokerRequestOptions, DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES, DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS, MessagingBroker, MessagingError,
  validate_messaging_topic,
};
use std::time::Duration;
use tokio::sync::mpsc;
use wasmtime::component::{ComponentExportIndex, Linker, Resource, ResourceType, WasmList, WasmStr};

const HOST_HEAP_BUDGET_ERR: &str = "WASI messaging host heap budget exceeded";
const NO_BROKER_ERR: &str = "messaging broker is not attached";

type WitMsgErr = messaging_wit::types::Error;
type WitReqOpts = messaging_wit::request_reply::RequestOptions;

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiMessagingClient {
  connection_id: String,
  broker: MessagingBroker,
  runtime: Option<tokio::runtime::Handle>,
  disconnected: bool,
  _reservation: HostHeapReservation,
}

impl Drop for WasiMessagingClient {
  fn drop(&mut self) {
    if self.disconnected {
      return;
    }
    self.disconnected = true;
    let broker = self.broker.clone();
    let conn_id = std::mem::take(&mut self.connection_id);
    let runtime = self.runtime.take();
    spawn_drop_cleanup(runtime, (broker, conn_id), |(broker, conn_id)| async move { broker.disconnect(&conn_id).await }, |(broker, conn_id)| async move { broker.disconnect(&conn_id).await });
  }
}

#[allow(unreachable_pub)]
pub struct WasiMessagingMessage {
  message: BrokerMessage,
  reply_tx: Option<mpsc::Sender<BrokerMessage>>,
  reservation: HostHeapReservation,
}

fn map_messaging_err(err: MessagingError) -> WitMsgErr {
  match err {
    MessagingError::Timeout => WitMsgErr::Timeout,
    MessagingError::Connection(m) => WitMsgErr::Connection(m),
    MessagingError::PermissionDenied(m) => WitMsgErr::PermissionDenied(m),
    MessagingError::InvalidData(m) | MessagingError::Json(m) | MessagingError::Utf8(m) => WitMsgErr::InvalidData(m),
    MessagingError::Codec(e) => WitMsgErr::InvalidData(e.to_string()),
    MessagingError::Other(m) => WitMsgErr::Other(m),
  }
}

pub(super) fn format_wit_messaging_err(err: WitMsgErr) -> String {
  match err {
    WitMsgErr::Timeout => "messaging operation timed out".to_owned(),
    WitMsgErr::Connection(m) => format!("messaging connection error: {m}"),
    WitMsgErr::PermissionDenied(m) => format!("messaging permission denied: {m}"),
    WitMsgErr::InvalidData(m) => format!("invalid messaging data: {m}"),
    WitMsgErr::Other(m) => m,
  }
}

fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), WitMsgErr> {
  check_cloud_payload_len(state, kind, len).map_err(WitMsgErr::InvalidData)
}

fn check_message_bounds(state: &WasmStoreState, msg: &BrokerMessage) -> Result<(), WitMsgErr> {
  if msg.metadata.len() > DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
    return Err(WitMsgErr::InvalidData(format!("messaging metadata entries ({}) exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})", msg.metadata.len())));
  }
  check_payload_len(state, "messaging message", msg.encoded_byte_len())
}

fn push_message(state: &mut WasmStoreState, message: BrokerMessage, reply_tx: Option<mpsc::Sender<BrokerMessage>>) -> Result<Resource<WasiMessagingMessage>, WitMsgErr> {
  check_message_bounds(state, &message)?;
  let bytes = message.encoded_byte_len();
  push_cloud_resource(state, bytes, HOST_HEAP_BUDGET_ERR, |reservation| WasiMessagingMessage { message, reply_tx, reservation }).map_err(WitMsgErr::Other)
}

fn take_message(state: &mut WasmStoreState, res: Resource<WasiMessagingMessage>) -> wasmtime::Result<WasiMessagingMessage> {
  Ok(state.wasi_cloud_resources.take_owned(&mut state.wasi_table, res)?)
}

fn resolve_connected_client(state: &WasmStoreState, client: &Resource<WasiMessagingClient>) -> wasmtime::Result<Result<(String, MessagingBroker), WitMsgErr>> {
  let entry = state.wasi_table.get(client)?;
  if entry.disconnected {
    return Ok(Err(WitMsgErr::Connection("messaging client is disconnected".to_owned())));
  }
  let Some(broker) = state.messaging_broker.clone() else {
    return Ok(Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())));
  };
  Ok(Ok((entry.connection_id.clone(), broker)))
}

fn validate_and_check_topic(state: &WasmStoreState, topic: &str) -> Result<(), WitMsgErr> {
  validate_messaging_topic(topic).map_err(WitMsgErr::InvalidData)?;
  state.caller_context.check_messaging_topic(topic).map_err(WitMsgErr::PermissionDenied)
}

fn trap_msg_err(err: WitMsgErr) -> wasmtime::Error {
  wasmtime::Error::msg(format_wit_messaging_err(err))
}

fn resize_message_reservation(entry: &mut WasiMessagingMessage, max: usize, next_total: usize) -> wasmtime::Result<()> {
  if next_total > max {
    return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
  }
  if !entry.reservation.try_resize(next_total) {
    return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
  }
  Ok(())
}

struct PreparedOutbound {
  conn_id: String,
  broker: MessagingBroker,
  topic_str: String,
  message: BrokerMessage,
  reservation: HostHeapReservation,
}

fn prepare_outbound_message(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, client: &Resource<WasiMessagingClient>, topic: &WasmStr, message: Resource<WasiMessagingMessage>, metric: &'static str,
) -> wasmtime::Result<Result<PreparedOutbound, WitMsgErr>> {
  let mut taken = take_message(store.data_mut(), message)?;
  if let Err(err) = charge_host_call(store, metric)? {
    return Ok(Err(WitMsgErr::Other(err)));
  }
  let topic_borrowed = topic.to_str(&*store)?;
  if let Err(err) = check_payload_len(store.data(), "messaging topic", topic_borrowed.len()) {
    return Ok(Err(err));
  }
  if let Err(err) = validate_and_check_topic(store.data(), &topic_borrowed) {
    return Ok(Err(err));
  }
  if let Err(err) = check_message_bounds(store.data(), &taken.message) {
    return Ok(Err(err));
  }
  let (conn_id, broker) = match resolve_connected_client(store.data(), client)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  if !taken.reservation.try_grow(topic_borrowed.len()) {
    return Ok(Err(WitMsgErr::Other(HOST_HEAP_BUDGET_ERR.to_owned())));
  }
  let topic_str = topic_borrowed.into_owned();
  Ok(Ok(PreparedOutbound { conn_id, broker, topic_str, message: taken.message, reservation: taken.reservation }))
}

pub(super) fn push_incoming_message(state: &mut WasmStoreState, message: BrokerMessage) -> wasmtime::Result<(Resource<WasiMessagingMessage>, mpsc::Receiver<BrokerMessage>)> {
  let (tx, rx) = mpsc::channel(DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES as usize);
  let res = push_message(state, message, Some(tx)).map_err(trap_msg_err)?;
  Ok((res, rx))
}

pub(super) fn find_incoming_handler_export(engine: &wasmtime::Engine, component: &wasmtime::component::Component) -> Option<(String, ComponentExportIndex)> {
  super::inspect::find_exported_handle_fn(engine, component, super::inspect::is_wasi_messaging_incoming_handler)
}

pub(super) type WasiMessagingHandler = super::inspect::IncomingHandler<(Resource<WasiMessagingMessage>,), (Result<(), WitMsgErr>,)>;

impl WasiMessagingHandler {
  pub(super) async fn call_handle(&self, store: &mut wasmtime::Store<WasmStoreState>, msg: Resource<WasiMessagingMessage>) -> wasmtime::Result<Result<(), WitMsgErr>> {
    let (res,) = self.call(store, (msg,)).await?;
    Ok(res)
  }
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  {
    let mut inst = linker.instance("wasi:messaging/types@0.2.0-draft")?;
    inst.resource("client", ResourceType::host::<WasiMessagingClient>(), drop_cloud_resource::<WasiMessagingClient>)?;
    inst.resource("message", ResourceType::host::<WasiMessagingMessage>(), drop_cloud_resource::<WasiMessagingMessage>)?;
    inst.func_wrap_async("[static]client.connect", |mut store, (name,): (WasmStr,)| {
      charge_async!(store, "wasi:messaging/types@0.2.0-draft.client.connect", WitMsgErr::Other);
      let (broker_name, connect_res, broker, timeout) = {
        let borrowed = try_trap_async!(name.to_str(&store));
        try_res_async!(check_payload_len(store.data(), "messaging broker name", borrowed.len()));
        try_res_async!(store.data().caller_context.check_messaging_connect(&borrowed).map_err(WitMsgErr::PermissionDenied));
        let Some(broker) = store.data().messaging_broker.clone() else {
          ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
        };
        let connect_res = try_res_async!(reserve_host_heap(store.data(), borrowed.len()).map_err(|_| WitMsgErr::Other(HOST_HEAP_BUDGET_ERR.to_owned())));
        (borrowed.into_owned(), connect_res, broker, store.data().caller_context.limits.max_call_duration)
      };
      Box::new(async move {
        let Some(connect_out) = run_with_opt_timeout(timeout, broker.connect(&broker_name)).await else {
          drop(connect_res);
          return Ok((Err(WitMsgErr::Timeout),));
        };
        let conn_id = match connect_out {
          Ok(id) => id,
          Err(err) => return Ok((Err(map_messaging_err(err)),)),
        };
        drop(connect_res);
        let runtime = tokio::runtime::Handle::try_current().ok();
        let res = push_cloud_resource(store.data_mut(), conn_id.len(), HOST_HEAP_BUDGET_ERR, |_reservation| WasiMessagingClient {
          connection_id: conn_id.clone(),
          broker: broker.clone(),
          runtime,
          disconnected: false,
          _reservation,
        });
        match res {
          Ok(handle) => Ok((Ok(handle),)),
          Err(err) => {
            let _ = run_with_opt_timeout(timeout, broker.disconnect(&conn_id)).await;
            Ok((Err(WitMsgErr::Other(err)),))
          }
        }
      })
    })?;
    inst.func_wrap_async("[method]client.disconnect", |mut store, (this,): (Resource<WasiMessagingClient>,)| {
      charge_async!(store, "wasi:messaging/types@0.2.0-draft.client.disconnect", WitMsgErr::Other);
      let (conn_id, broker, timeout) = {
        let Some(broker) = store.data().messaging_broker.clone() else {
          ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
        };
        let timeout = store.data().caller_context.limits.max_call_duration;
        let entry = try_trap_async!(store.data_mut().wasi_table.get_mut(&this));
        if entry.disconnected {
          ready_ret!(Ok((Err(WitMsgErr::Connection("messaging client is already disconnected".to_owned())),)));
        }
        entry.disconnected = true;
        (entry.connection_id.clone(), broker, timeout)
      };
      Box::new(async move {
        let res = run_with_opt_timeout(timeout, broker.disconnect(&conn_id)).await.map_or(Err(WitMsgErr::Timeout), |r| r.map_err(map_messaging_err));
        Ok((res,))
      })
    })?;
    inst.func_wrap("[constructor]message", |mut store, (data,): (WasmList<u8>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.new");
      let (bytes, reservation) = {
        let slice = data.as_le_slice(&store);
        check_payload_len(store.data(), "messaging payload", slice.len()).map_err(trap_msg_err)?;
        let res = reserve_host_heap(store.data(), slice.len()).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
        (slice.to_vec(), res)
      };
      let state = store.data_mut();
      let handle = state
        .wasi_cloud_resources
        .push(&mut state.wasi_table, WasiMessagingMessage { message: BrokerMessage::new(bytes), reply_tx: None, reservation })
        .map_err(|err| wasmtime::Error::msg(format!("WASI resource table limit exceeded: {err}")))?;
      Ok((handle,))
    })?;
    inst.func_wrap("[method]message.topic", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.topic");
      let (topic, res) = {
        let state = store.data();
        match state.wasi_table.get(&this)?.message.topic.as_deref() {
          Some(t) => {
            check_payload_len(state, "messaging topic", t.len()).map_err(trap_msg_err)?;
            let res = reserve_host_heap(state, t.len()).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
            (Some(t.to_owned()), res)
          }
          None => (None, state.host_heap_budget.empty_reservation()),
        }
      };
      store.data_mut().retain_lowering_reservation(res);
      Ok((topic,))
    })?;
    inst.func_wrap("[method]message.content-type", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.content-type");
      let (ct, res) = {
        let state = store.data();
        match state.wasi_table.get(&this)?.message.content_type.as_deref() {
          Some(c) => {
            check_payload_len(state, "messaging content-type", c.len()).map_err(trap_msg_err)?;
            let res = reserve_host_heap(state, c.len()).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
            (Some(c.to_owned()), res)
          }
          None => (None, state.host_heap_budget.empty_reservation()),
        }
      };
      store.data_mut().retain_lowering_reservation(res);
      Ok((ct,))
    })?;
    inst.func_wrap("[method]message.set-content-type", |mut store, (this, ct): (Resource<WasiMessagingMessage>, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-content-type");
      let (ct_len, max) = {
        let borrowed = ct.to_str(&store)?;
        check_payload_len(store.data(), "messaging content-type", borrowed.len()).map_err(trap_msg_err)?;
        (borrowed.len(), store.data().caller_context.max_payload_bytes())
      };
      {
        let entry = store.data_mut().wasi_table.get_mut(&this)?;
        let old_len = entry.message.content_type.as_ref().map_or(0, String::len);
        let next_total = entry.message.encoded_byte_len().saturating_sub(old_len).saturating_add(ct_len);
        resize_message_reservation(entry, max, next_total)?;
      }
      let ct_owned = ct.to_str(&store)?.into_owned();
      store.data_mut().wasi_table.get_mut(&this)?.message.content_type = Some(ct_owned);
      Ok(())
    })?;
    inst.func_wrap("[method]message.metadata", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.metadata");
      let (out, res) = {
        let state = store.data();
        let meta = &state.wasi_table.get(&this)?.message.metadata;
        if meta.is_empty() {
          (None, state.host_heap_budget.empty_reservation())
        } else {
          let bytes = meta.iter().fold(meta.len().saturating_mul(size_of::<(String, String)>()), |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()));
          let res = reserve_host_heap(state, bytes).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
          (Some(meta.clone()), res)
        }
      };
      store.data_mut().retain_lowering_reservation(res);
      Ok((out,))
    })?;
    inst.func_wrap("[method]message.set-metadata", |mut store, (this, meta): (Resource<WasiMessagingMessage>, WasmList<(WasmStr, WasmStr)>)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-metadata");
      if meta.len() > DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
        return Err(wasmtime::Error::msg(format!("messaging metadata entries ({}) exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})", meta.len())));
      }
      let max = store.data().caller_context.max_payload_bytes();
      let (base, old_meta_bytes) = {
        let entry = store.data().wasi_table.get(&this)?;
        let base = entry.message.data.len().saturating_add(entry.message.topic.as_ref().map_or(0, String::len)).saturating_add(entry.message.content_type.as_ref().map_or(0, String::len));
        (base, entry.message.encoded_byte_len().saturating_sub(base))
      };
      let mut meta_bytes = 0usize;
      for i in 0..meta.len() {
        let Some(item) = meta.get(&mut store, i) else {
          break;
        };
        let (k, v) = item?;
        let (ks, vs) = (k.to_str(&store)?, v.to_str(&store)?);
        add_bounded_pair_payload(&mut meta_bytes, ks.len(), vs.len(), max, "messaging metadata").map_err(wasmtime::Error::msg)?;
        let next_total = base.checked_add(meta_bytes).ok_or_else(|| wasmtime::Error::msg(format!("messaging message exceeds maximum allowed ({max} bytes)")))?;
        if next_total > max {
          return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
        }
      }
      let extra_needed = meta_bytes.saturating_sub(old_meta_bytes);
      let _extra_res = reserve_host_heap(store.data(), extra_needed).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
      let mut entries = Vec::with_capacity(meta.len());
      for i in 0..meta.len() {
        let Some(item) = meta.get(&mut store, i) else {
          break;
        };
        let (k, v) = item?;
        let (ks, vs) = (k.to_str(&store)?, v.to_str(&store)?);
        entries.push((ks.into_owned(), vs.into_owned()));
      }
      drop(_extra_res);
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      resize_message_reservation(entry, max, base.saturating_add(meta_bytes))?;
      entry.message.metadata = entries;
      Ok(())
    })?;
    inst.func_wrap("[method]message.add-metadata", |mut store, (this, key, val): (Resource<WasiMessagingMessage>, WasmStr, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.add-metadata");
      let (k_len, v_len, max) = {
        let ks = key.to_str(&store)?;
        check_payload_len(store.data(), "messaging metadata key", ks.len()).map_err(trap_msg_err)?;
        let vs = val.to_str(&store)?;
        check_payload_len(store.data(), "messaging metadata value", vs.len()).map_err(trap_msg_err)?;
        (ks.len(), vs.len(), store.data().caller_context.max_payload_bytes())
      };
      {
        let entry = store.data_mut().wasi_table.get_mut(&this)?;
        if entry.message.metadata.len() >= DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
          return Err(wasmtime::Error::msg(format!("messaging metadata entries exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})")));
        }
        let next_total = entry.message.encoded_byte_len().saturating_add(k_len).saturating_add(v_len);
        resize_message_reservation(entry, max, next_total)?;
      }
      let (k, v) = (key.to_str(&store)?.into_owned(), val.to_str(&store)?.into_owned());
      store.data_mut().wasi_table.get_mut(&this)?.message.metadata.push((k, v));
      Ok(())
    })?;
    inst.func_wrap("[method]message.remove-metadata", |mut store, (this, key): (Resource<WasiMessagingMessage>, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.remove-metadata");
      let key_str = {
        let borrowed = key.to_str(&store)?;
        check_payload_len(store.data(), "messaging metadata key", borrowed.len()).map_err(trap_msg_err)?;
        let _res = reserve_host_heap(store.data(), borrowed.len()).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
        borrowed.into_owned()
      };
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      entry.message.metadata.retain(|(k, _)| k != &key_str);
      let next_total = entry.message.encoded_byte_len();
      let _ = entry.reservation.try_resize(next_total);
      Ok(())
    })?;
    inst.func_wrap("[method]message.data", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.data");
      let (data, res) = {
        let state = store.data();
        let slice = state.wasi_table.get(&this)?.message.data.as_slice();
        check_payload_len(state, "messaging payload", slice.len()).map_err(trap_msg_err)?;
        let res = reserve_host_heap(state, slice.len()).map_err(|_| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
        (slice.to_vec(), res)
      };
      store.data_mut().retain_lowering_reservation(res);
      Ok((data,))
    })?;
    inst.func_wrap("[method]message.set-data", |mut store, (this, data): (Resource<WasiMessagingMessage>, WasmList<u8>)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-data");
      let (data_len, max) = {
        let slice = data.as_le_slice(&store);
        check_payload_len(store.data(), "messaging payload", slice.len()).map_err(trap_msg_err)?;
        (slice.len(), store.data().caller_context.max_payload_bytes())
      };
      {
        let entry = store.data_mut().wasi_table.get_mut(&this)?;
        let next_total = entry.message.encoded_byte_len().saturating_sub(entry.message.data.len()).saturating_add(data_len);
        resize_message_reservation(entry, max, next_total)?;
      }
      let bytes = data.as_le_slice(&store).to_vec();
      store.data_mut().wasi_table.get_mut(&this)?.message.data = bytes;
      Ok(())
    })?;
  }
  {
    let mut inst = linker.instance("wasi:messaging/producer@0.2.0-draft")?;
    inst.func_wrap_async("send", |mut store, (client, topic, message): (Resource<WasiMessagingClient>, WasmStr, Resource<WasiMessagingMessage>)| {
      let PreparedOutbound { conn_id, broker, topic_str, message: msg, reservation } =
        try_res_async!(try_trap_async!(prepare_outbound_message(&mut store, &client, &topic, message, "wasi:messaging/producer@0.2.0-draft.send",)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let _reservation = reservation;
        let res = run_with_opt_timeout(timeout, broker.publish(&conn_id, topic_str, msg)).await.map_or(Err(WitMsgErr::Timeout), |r| r.map_err(map_messaging_err));
        Ok((res,))
      })
    })?;
  }
  {
    let mut inst = linker.instance("wasi:messaging/request-reply@0.2.0-draft")?;
    inst.func_wrap_async("request", |mut store, (client, topic, message, options): (Resource<WasiMessagingClient>, WasmStr, Resource<WasiMessagingMessage>, Option<WitReqOpts>)| {
      let PreparedOutbound { conn_id, broker, topic_str, message: msg, reservation } =
        try_res_async!(try_trap_async!(prepare_outbound_message(&mut store, &client, &topic, message, "wasi:messaging/request-reply@0.2.0-draft.request",)));
      let caller = &store.data().caller_context;
      let mut max_timeout_ms = caller.max_messaging_request_timeout_ms();
      if let Some(max_call) = caller.limits.max_call_duration {
        max_timeout_ms = max_timeout_ms.min(u32::try_from(max_call.as_millis()).unwrap_or(u32::MAX));
      }
      let clamped_timeout_ms = options.as_ref().and_then(|o| o.timeout_ms).unwrap_or(DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS).min(max_timeout_ms);
      let req_dur = Duration::from_millis(u64::from(clamped_timeout_ms));
      let host_timeout = Some(caller.limits.max_call_duration.map_or(req_dur, |d| d.min(req_dur)));
      let opts = Some(BrokerRequestOptions { expected_replies: options.and_then(|o| o.expected_replies), timeout_ms: Some(clamped_timeout_ms) });
      Box::new(async move {
        let replies = {
          let _reservation = reservation;
          match run_with_opt_timeout(host_timeout, broker.request(&conn_id, topic_str, msg, opts)).await {
            Some(Ok(r)) => r,
            Some(Err(err)) => return Ok((Err(map_messaging_err(err)),)),
            None => return Ok((Err(WitMsgErr::Timeout),)),
          }
        };
        let mut handles = Vec::with_capacity(replies.len());
        for reply in replies {
          match push_message(store.data_mut(), reply, None) {
            Ok(h) => handles.push(h),
            Err(err) => {
              for h in handles {
                let _ = take_message(store.data_mut(), h);
              }
              return Ok((Err(err),));
            }
          }
        }
        Ok((Ok(handles),))
      })
    })?;
    inst.func_wrap_async("reply", |mut store, (reply_to, reply_msg): (Resource<WasiMessagingMessage>, Resource<WasiMessagingMessage>)| {
      let taken_to = try_trap_async!(take_message(store.data_mut(), reply_to));
      let taken_reply = try_trap_async!(take_message(store.data_mut(), reply_msg));
      charge_async!(store, "wasi:messaging/request-reply@0.2.0-draft.reply", WitMsgErr::Other);
      try_res_async!(check_message_bounds(store.data(), &taken_reply.message));
      let Some(tx) = taken_to.reply_tx else {
        ready_ret!(Ok((Err(WitMsgErr::InvalidData("message has no reply channel".to_owned())),)));
      };
      let WasiMessagingMessage { message: reply, reservation, .. } = taken_reply;
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let _reservation = reservation;
        match run_with_opt_timeout(timeout, tx.send(reply)).await {
          Some(Ok(())) => Ok((Ok(()),)),
          Some(Err(_)) => Ok((Err(WitMsgErr::Other("reply channel closed".to_owned())),)),
          None => Ok((Err(WitMsgErr::Timeout),)),
        }
      })
    })?;
  }
  Ok(())
}
