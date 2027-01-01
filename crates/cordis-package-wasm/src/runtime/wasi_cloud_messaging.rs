use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::{check_payload_len as check_cloud_payload_len, drop_cloud_resource, lift_bounded_bytes as lift_cloud_bytes, lift_bounded_str as lift_cloud_str, messaging_wit, push_cloud_resource},
};
use crate::stores::{
  BrokerMessage, BrokerRequestOptions, DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES, DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS, MessagingBroker, MessagingError,
  validate_messaging_topic,
};
use tokio::sync::mpsc;
use wasmtime::component::{ComponentExportIndex, InstancePre, Linker, Resource, ResourceType, TypedFunc, WasmList, WasmStr};

const HOST_HEAP_BUDGET_ERR: &str = "WASI messaging host heap budget exceeded";
const NO_BROKER_ERR: &str = "messaging broker is not attached";

type WitMsgErr = messaging_wit::types::Error;
type WitReqOpts = messaging_wit::request_reply::RequestOptions;

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiMessagingClient {
  connection_id: String,
  broker: MessagingBroker,
  disconnected: bool,
  _reservation: HostHeapReservation,
}

impl Drop for WasiMessagingClient {
  fn drop(&mut self) {
    if self.disconnected {
      return;
    }
    self.disconnected = true;
    let fut = self.broker.disconnect(&self.connection_id);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      handle.spawn(async move {
        let _ = fut.await;
      });
    } else {
      let _ = futures_util::FutureExt::now_or_never(fut);
    }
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
    MessagingError::InvalidData(m) => WitMsgErr::InvalidData(m),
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

fn lift_bounded_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<String, WitMsgErr>> {
  Ok(lift_cloud_str(store, s, kind)?.map_err(WitMsgErr::InvalidData))
}

fn lift_bounded_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<Vec<u8>, WitMsgErr> {
  lift_cloud_bytes(store, b, kind).map_err(WitMsgErr::InvalidData)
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
  let taken = take_message(store.data_mut(), message)?;
  if let Err(err) = charge_host_call(store, metric)? {
    return Ok(Err(WitMsgErr::Other(err)));
  }
  let topic_str = match lift_bounded_str(store, topic, "messaging topic")? {
    Ok(t) => t,
    Err(err) => return Ok(Err(err)),
  };
  if let Err(err) = validate_and_check_topic(store.data(), &topic_str) {
    return Ok(Err(err));
  }
  if let Err(err) = check_message_bounds(store.data(), &taken.message) {
    return Ok(Err(err));
  }
  let (conn_id, broker) = match resolve_connected_client(store.data(), client)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  Ok(Ok(PreparedOutbound { conn_id, broker, topic_str, message: taken.message, reservation: taken.reservation }))
}

pub(super) fn push_incoming_message(state: &mut WasmStoreState, message: BrokerMessage) -> wasmtime::Result<(Resource<WasiMessagingMessage>, mpsc::Receiver<BrokerMessage>)> {
  let (tx, rx) = mpsc::channel(DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES as usize);
  let res = push_message(state, message, Some(tx)).map_err(trap_msg_err)?;
  Ok((res, rx))
}

pub(super) fn find_incoming_handler_export(engine: &wasmtime::Engine, component: &wasmtime::component::Component) -> Option<(String, ComponentExportIndex)> {
  component.component_type().exports(engine).find_map(|(name, _)| {
    if !super::inspect::is_wasi_messaging_incoming_handler(name) {
      return None;
    }
    let iface_idx = component.get_export_index(None, name)?;
    let handle_idx = component.get_export_index(Some(&iface_idx), "handle")?;
    Some((name.to_owned(), handle_idx))
  })
}

pub(super) struct WasiMessagingHandlerPre {
  instance_pre: InstancePre<WasmStoreState>,
  handle_index: ComponentExportIndex,
}

impl WasiMessagingHandlerPre {
  pub(super) fn new(instance_pre: InstancePre<WasmStoreState>, handle_index: ComponentExportIndex) -> Self {
    Self { instance_pre, handle_index }
  }
  pub(super) async fn instantiate_async(&self, store: &mut wasmtime::Store<WasmStoreState>) -> wasmtime::Result<WasiMessagingHandler> {
    let instance = self.instance_pre.instantiate_async(&mut *store).await?;
    Ok(WasiMessagingHandler { handle: instance.get_typed_func::<(Resource<WasiMessagingMessage>,), (Result<(), WitMsgErr>,)>(&mut *store, &self.handle_index)? })
  }
}

pub(super) struct WasiMessagingHandler {
  handle: TypedFunc<(Resource<WasiMessagingMessage>,), (Result<(), WitMsgErr>,)>,
}

impl WasiMessagingHandler {
  pub(super) async fn call_handle(&self, store: &mut wasmtime::Store<WasmStoreState>, msg: Resource<WasiMessagingMessage>) -> wasmtime::Result<Result<(), WitMsgErr>> {
    let (res,) = self.handle.call_async(store, (msg,)).await?;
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
      let broker_name = try_res_async!(try_trap_async!(lift_bounded_str(&store, &name, "messaging broker name")));
      try_res_async!(store.data().caller_context.check_messaging_connect(&broker_name).map_err(WitMsgErr::PermissionDenied));
      let Some(broker) = store.data().messaging_broker.clone() else {
        ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
      };
      Box::new(async move {
        let conn_id = match broker.connect(&broker_name).await {
          Ok(id) => id,
          Err(err) => return Ok((Err(map_messaging_err(err)),)),
        };
        let res = push_cloud_resource(store.data_mut(), conn_id.len(), HOST_HEAP_BUDGET_ERR, |_reservation| WasiMessagingClient {
          connection_id: conn_id.clone(),
          broker: broker.clone(),
          disconnected: false,
          _reservation,
        });
        match res {
          Ok(handle) => Ok((Ok(handle),)),
          Err(err) => {
            let _ = broker.disconnect(&conn_id).await;
            Ok((Err(WitMsgErr::Other(err)),))
          }
        }
      })
    })?;
    inst.func_wrap_async("[method]client.disconnect", |mut store, (this,): (Resource<WasiMessagingClient>,)| {
      charge_async!(store, "wasi:messaging/types@0.2.0-draft.client.disconnect", WitMsgErr::Other);
      let (conn_id, broker) = {
        let Some(broker) = store.data().messaging_broker.clone() else {
          ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
        };
        let entry = try_trap_async!(store.data_mut().wasi_table.get_mut(&this));
        if entry.disconnected {
          ready_ret!(Ok((Err(WitMsgErr::Connection("messaging client is already disconnected".to_owned())),)));
        }
        entry.disconnected = true;
        (entry.connection_id.clone(), broker)
      };
      Box::new(async move { Ok((broker.disconnect(&conn_id).await.map_err(map_messaging_err),)) })
    })?;
    inst.func_wrap("[constructor]message", |mut store, (data,): (WasmList<u8>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.new");
      let bytes = lift_bounded_bytes(&store, &data, "messaging payload").map_err(trap_msg_err)?;
      let handle = push_message(store.data_mut(), BrokerMessage::new(bytes), None).map_err(trap_msg_err)?;
      Ok((handle,))
    })?;
    inst.func_wrap("[method]message.topic", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.topic");
      Ok((store.data().wasi_table.get(&this)?.message.topic.clone(),))
    })?;
    inst.func_wrap("[method]message.content-type", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.content-type");
      Ok((store.data().wasi_table.get(&this)?.message.content_type.clone(),))
    })?;
    inst.func_wrap("[method]message.set-content-type", |mut store, (this, ct): (Resource<WasiMessagingMessage>, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-content-type");
      let ct = lift_bounded_str(&store, &ct, "messaging content-type")?.map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      let old_len = entry.message.content_type.as_ref().map_or(0, String::len);
      let next_total = entry.message.encoded_byte_len().saturating_sub(old_len).saturating_add(ct.len());
      resize_message_reservation(entry, max, next_total)?;
      entry.message.content_type = Some(ct);
      Ok(())
    })?;
    inst.func_wrap("[method]message.metadata", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.metadata");
      let meta = &store.data().wasi_table.get(&this)?.message.metadata;
      Ok(((!meta.is_empty()).then(|| meta.clone()),))
    })?;
    inst.func_wrap("[method]message.set-metadata", |mut store, (this, meta): (Resource<WasiMessagingMessage>, WasmList<(WasmStr, WasmStr)>)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-metadata");
      if meta.len() > DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
        return Err(wasmtime::Error::msg(format!("messaging metadata entries ({}) exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})", meta.len())));
      }
      let max = store.data().caller_context.max_payload_bytes();
      let base = {
        let entry = store.data().wasi_table.get(&this)?;
        entry.message.data.len().saturating_add(entry.message.topic.as_ref().map_or(0, String::len)).saturating_add(entry.message.content_type.as_ref().map_or(0, String::len))
      };
      let mut entries = Vec::with_capacity(meta.len());
      let mut meta_bytes = 0usize;
      for i in 0..meta.len() {
        let Some(item) = meta.get(&mut store, i) else {
          break;
        };
        let (k, v) = item?;
        let (ks, vs) = (k.to_str(&store)?, v.to_str(&store)?);
        let next_meta_bytes =
          meta_bytes.checked_add(ks.len()).and_then(|n| n.checked_add(vs.len())).ok_or_else(|| wasmtime::Error::msg(format!("messaging metadata exceeds maximum allowed ({max} bytes)")))?;
        if next_meta_bytes > max {
          return Err(wasmtime::Error::msg(format!("messaging metadata ({next_meta_bytes} bytes) exceeds maximum allowed ({max} bytes)")));
        }
        let next_total = base.checked_add(next_meta_bytes).ok_or_else(|| wasmtime::Error::msg(format!("messaging message exceeds maximum allowed ({max} bytes)")))?;
        if next_total > max {
          return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
        }
        meta_bytes = next_meta_bytes;
        entries.push((ks.into_owned(), vs.into_owned()));
      }
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      resize_message_reservation(entry, max, base.saturating_add(meta_bytes))?;
      entry.message.metadata = entries;
      Ok(())
    })?;
    inst.func_wrap("[method]message.add-metadata", |mut store, (this, key, val): (Resource<WasiMessagingMessage>, WasmStr, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.add-metadata");
      let k = lift_bounded_str(&store, &key, "messaging metadata key")?.map_err(trap_msg_err)?;
      let v = lift_bounded_str(&store, &val, "messaging metadata value")?.map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      if entry.message.metadata.len() >= DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
        return Err(wasmtime::Error::msg(format!("messaging metadata entries exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})")));
      }
      let next_total = entry.message.encoded_byte_len().saturating_add(k.len()).saturating_add(v.len());
      resize_message_reservation(entry, max, next_total)?;
      entry.message.metadata.push((k, v));
      Ok(())
    })?;
    inst.func_wrap("[method]message.remove-metadata", |mut store, (this, key): (Resource<WasiMessagingMessage>, WasmStr)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.remove-metadata");
      let key_str = lift_bounded_str(&store, &key, "messaging metadata key")?.map_err(trap_msg_err)?;
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      entry.message.metadata.retain(|(k, _)| k != &key_str);
      let next_total = entry.message.encoded_byte_len();
      let _ = entry.reservation.try_resize(next_total);
      Ok(())
    })?;
    inst.func_wrap("[method]message.data", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.data");
      let data = store.data().wasi_table.get(&this)?.message.data.clone();
      check_payload_len(store.data(), "messaging payload", data.len()).map_err(trap_msg_err)?;
      Ok((data,))
    })?;
    inst.func_wrap("[method]message.set-data", |mut store, (this, data): (Resource<WasiMessagingMessage>, WasmList<u8>)| {
      charge_trap!(store, "wasi:messaging/types@0.2.0-draft.message.set-data");
      let bytes = lift_bounded_bytes(&store, &data, "messaging payload").map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      let next_total = entry.message.encoded_byte_len().saturating_sub(entry.message.data.len()).saturating_add(bytes.len());
      resize_message_reservation(entry, max, next_total)?;
      entry.message.data = bytes;
      Ok(())
    })?;
  }
  {
    let mut inst = linker.instance("wasi:messaging/producer@0.2.0-draft")?;
    inst.func_wrap_async("send", |mut store, (client, topic, message): (Resource<WasiMessagingClient>, WasmStr, Resource<WasiMessagingMessage>)| {
      let PreparedOutbound { conn_id, broker, topic_str, message: msg, reservation } =
        try_res_async!(try_trap_async!(prepare_outbound_message(&mut store, &client, &topic, message, "wasi:messaging/producer@0.2.0-draft.send",)));
      Box::new(async move {
        let _reservation = reservation;
        Ok((broker.publish(&conn_id, topic_str, msg).await.map_err(map_messaging_err),))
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
      let opts = Some(BrokerRequestOptions { expected_replies: options.and_then(|o| o.expected_replies), timeout_ms: Some(clamped_timeout_ms) });
      Box::new(async move {
        let replies = {
          let _reservation = reservation;
          match broker.request(&conn_id, topic_str, msg, opts).await {
            Ok(r) => r,
            Err(err) => return Ok((Err(map_messaging_err(err)),)),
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
      Box::new(async move {
        let _reservation = reservation;
        match tx.send(reply).await {
          Ok(()) => Ok((Ok(()),)),
          Err(_) => Ok((Err(WitMsgErr::Other("reply channel closed".to_owned())),)),
        }
      })
    })?;
  }
  Ok(())
}
