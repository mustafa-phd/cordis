use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::messaging_wit,
};
use crate::stores::{BrokerMessage, BrokerRequestOptions, DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES, MessagingBroker, MessagingError, validate_messaging_topic};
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
  disconnected: bool,
  _reservation: HostHeapReservation,
}

#[allow(unreachable_pub)]
pub struct WasiMessagingMessage {
  message: BrokerMessage,
  reply_tx: Option<mpsc::Sender<BrokerMessage>>,
  reservation: HostHeapReservation,
}

pub(super) fn map_messaging_err(err: MessagingError) -> WitMsgErr {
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
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(WitMsgErr::InvalidData(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)"))) } else { Ok(()) }
}

fn check_message_bounds(state: &WasmStoreState, msg: &BrokerMessage) -> Result<(), WitMsgErr> {
  if msg.metadata.len() > DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
    return Err(WitMsgErr::InvalidData(format!("messaging metadata entries ({}) exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})", msg.metadata.len())));
  }
  check_payload_len(state, "messaging message", msg.encoded_byte_len())
}

fn lift_bounded_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<String, WitMsgErr>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_payload_len(store.data(), kind, borrowed.len()) {
    return Ok(Err(err));
  }
  Ok(Ok(borrowed.into_owned()))
}

fn lift_bounded_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<Vec<u8>, WitMsgErr> {
  let slice = b.as_le_slice(store);
  check_payload_len(store.data(), kind, slice.len())?;
  Ok(slice.to_vec())
}

fn push_message(state: &mut WasmStoreState, message: BrokerMessage, reply_tx: Option<mpsc::Sender<BrokerMessage>>) -> Result<Resource<WasiMessagingMessage>, WitMsgErr> {
  check_message_bounds(state, &message)?;
  let bytes = message.encoded_byte_len();
  let Some(reservation) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(WitMsgErr::Other(HOST_HEAP_BUDGET_ERR.to_owned()));
  };
  state.wasi_cloud_resources.push(&mut state.wasi_table, WasiMessagingMessage { message, reply_tx, reservation }).map_err(|err| WitMsgErr::Other(format!("WASI resource table limit exceeded: {err}")))
}

fn take_message(state: &mut WasmStoreState, res: Resource<WasiMessagingMessage>) -> wasmtime::Result<WasiMessagingMessage> {
  let msg = state.wasi_table.delete(res)?;
  state.wasi_cloud_resources.dec();
  Ok(msg)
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

macro_rules! charge_msg_async {
  ($store:expr, $metric:literal) => {
    match charge_host_call(&mut $store, $metric) {
      Ok(Ok(())) => {}
      Ok(Err(err)) => ready_ret!(Ok((Err(WitMsgErr::Other(err)),))),
      Err(err) => ready_ret!(Err(err)),
    }
  };
}

macro_rules! try_trap_async {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => ready_ret!(Err(err)),
    }
  };
}

macro_rules! try_msg_async {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => ready_ret!(Ok((Err(err),))),
    }
  };
}

pub(super) fn push_incoming_message(state: &mut WasmStoreState, message: BrokerMessage) -> wasmtime::Result<(Resource<WasiMessagingMessage>, mpsc::Receiver<BrokerMessage>)> {
  let (tx, rx) = mpsc::channel(DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES as usize);
  let res = push_message(state, message, Some(tx)).map_err(trap_msg_err)?;
  Ok((res, rx))
}

fn is_wasi_messaging_incoming_handler_iface(name: &str) -> bool {
  name == "wasi:messaging/incoming-handler" || name == "wasi:messaging/incoming-handler@0.2.0-draft"
}

pub(super) fn find_incoming_handler_export(engine: &wasmtime::Engine, component: &wasmtime::component::Component) -> Option<(String, ComponentExportIndex)> {
  component.component_type().exports(engine).find_map(|(name, _)| {
    if !is_wasi_messaging_incoming_handler_iface(name) {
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
    inst.resource("client", ResourceType::host::<WasiMessagingClient>(), |mut store, rep| {
      let d = store.data_mut();
      d.wasi_cloud_resources.drop_rep::<WasiMessagingClient>(&mut d.wasi_table, rep)
    })?;
    inst.resource("message", ResourceType::host::<WasiMessagingMessage>(), |mut store, rep| {
      let d = store.data_mut();
      d.wasi_cloud_resources.drop_rep::<WasiMessagingMessage>(&mut d.wasi_table, rep)
    })?;
    inst.func_wrap_async("[static]client.connect", |mut store, (name,): (WasmStr,)| {
      charge_msg_async!(store, "wasi:messaging/types@0.2.0-draft.client.connect");
      let broker_name = try_msg_async!(try_trap_async!(lift_bounded_str(&store, &name, "messaging broker name")));
      let Some(broker) = store.data().messaging_broker.clone() else {
        ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
      };
      Box::new(async move {
        let conn_id = match broker.connect(&broker_name).await {
          Ok(id) => id,
          Err(err) => return Ok((Err(map_messaging_err(err)),)),
        };
        let d = store.data_mut();
        let Some(reservation) = d.host_heap_budget.try_reserve(conn_id.len()) else {
          let _ = broker.disconnect(&conn_id).await;
          return Ok((Err(WitMsgErr::Other(HOST_HEAP_BUDGET_ERR.to_owned())),));
        };
        let res = d.wasi_cloud_resources.push(&mut d.wasi_table, WasiMessagingClient { connection_id: conn_id.clone(), disconnected: false, _reservation: reservation });
        match res {
          Ok(handle) => Ok((Ok(handle),)),
          Err(err) => {
            let _ = broker.disconnect(&conn_id).await;
            Ok((Err(WitMsgErr::Other(format!("WASI resource table limit exceeded: {err}"))),))
          }
        }
      })
    })?;
    inst.func_wrap_async("[method]client.disconnect", |mut store, (this,): (Resource<WasiMessagingClient>,)| {
      charge_msg_async!(store, "wasi:messaging/types@0.2.0-draft.client.disconnect");
      let (conn_id, broker) = {
        let Some(broker) = store.data().messaging_broker.clone() else {
          ready_ret!(Ok((Err(WitMsgErr::Connection(NO_BROKER_ERR.to_owned())),)));
        };
        let entry = try_trap_async!(store.data_mut().wasi_table.get_mut(&this).map_err(wasmtime::Error::from));
        if entry.disconnected {
          ready_ret!(Ok((Err(WitMsgErr::Connection("messaging client is already disconnected".to_owned())),)));
        }
        entry.disconnected = true;
        (entry.connection_id.clone(), broker)
      };
      Box::new(async move { Ok((broker.disconnect(&conn_id).await.map_err(map_messaging_err),)) })
    })?;
    inst.func_wrap("[constructor]message", |mut store, (data,): (WasmList<u8>,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.new")? {
        return Err(wasmtime::Error::msg(err));
      }
      let bytes = lift_bounded_bytes(&store, &data, "messaging payload").map_err(trap_msg_err)?;
      let handle = push_message(store.data_mut(), BrokerMessage::new(bytes), None).map_err(trap_msg_err)?;
      Ok((handle,))
    })?;
    inst.func_wrap("[method]message.topic", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.topic")? {
        return Err(wasmtime::Error::msg(err));
      }
      Ok((store.data().wasi_table.get(&this)?.message.topic.clone(),))
    })?;
    inst.func_wrap("[method]message.content-type", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.content-type")? {
        return Err(wasmtime::Error::msg(err));
      }
      Ok((store.data().wasi_table.get(&this)?.message.content_type.clone(),))
    })?;
    inst.func_wrap("[method]message.set-content-type", |mut store, (this, ct): (Resource<WasiMessagingMessage>, WasmStr)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.set-content-type")? {
        return Err(wasmtime::Error::msg(err));
      }
      let ct = lift_bounded_str(&store, &ct, "messaging content-type")?.map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      let old_len = entry.message.content_type.as_ref().map_or(0, String::len);
      let next_total = entry.message.encoded_byte_len().saturating_sub(old_len).saturating_add(ct.len());
      if next_total > max {
        return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
      }
      if !entry.reservation.try_resize(next_total) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      entry.message.content_type = Some(ct);
      Ok(())
    })?;
    inst.func_wrap("[method]message.metadata", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.metadata")? {
        return Err(wasmtime::Error::msg(err));
      }
      let meta = &store.data().wasi_table.get(&this)?.message.metadata;
      Ok(((!meta.is_empty()).then(|| meta.clone()),))
    })?;
    inst.func_wrap("[method]message.set-metadata", |mut store, (this, meta): (Resource<WasiMessagingMessage>, WasmList<(WasmStr, WasmStr)>)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.set-metadata")? {
        return Err(wasmtime::Error::msg(err));
      }
      if meta.len() > DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
        return Err(wasmtime::Error::msg(format!("messaging metadata entries ({}) exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})", meta.len())));
      }
      let max = store.data().caller_context.max_payload_bytes();
      let mut entries = Vec::with_capacity(meta.len());
      let mut meta_bytes = 0usize;
      for i in 0..meta.len() {
        let Some(item) = meta.get(&mut store, i) else {
          break;
        };
        let (k, v) = item?;
        let ks = k.to_str(&store)?.into_owned();
        let vs = v.to_str(&store)?.into_owned();
        meta_bytes = meta_bytes.saturating_add(ks.len()).saturating_add(vs.len());
        if meta_bytes > max {
          return Err(wasmtime::Error::msg(format!("messaging metadata ({meta_bytes} bytes) exceeds maximum allowed ({max} bytes)")));
        }
        entries.push((ks, vs));
      }
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      let base = entry.message.data.len().saturating_add(entry.message.topic.as_ref().map_or(0, String::len)).saturating_add(entry.message.content_type.as_ref().map_or(0, String::len));
      let next_total = base.saturating_add(meta_bytes);
      if next_total > max {
        return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
      }
      if !entry.reservation.try_resize(next_total) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      entry.message.metadata = entries;
      Ok(())
    })?;
    inst.func_wrap("[method]message.add-metadata", |mut store, (this, key, val): (Resource<WasiMessagingMessage>, WasmStr, WasmStr)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.add-metadata")? {
        return Err(wasmtime::Error::msg(err));
      }
      let k = lift_bounded_str(&store, &key, "messaging metadata key")?.map_err(trap_msg_err)?;
      let v = lift_bounded_str(&store, &val, "messaging metadata value")?.map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      if entry.message.metadata.len() >= DEFAULT_MAX_MESSAGING_METADATA_ENTRIES {
        return Err(wasmtime::Error::msg(format!("messaging metadata entries exceed maximum allowed ({DEFAULT_MAX_MESSAGING_METADATA_ENTRIES})")));
      }
      let next_total = entry.message.encoded_byte_len().saturating_add(k.len()).saturating_add(v.len());
      if next_total > max {
        return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
      }
      if !entry.reservation.try_resize(next_total) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      entry.message.metadata.push((k, v));
      Ok(())
    })?;
    inst.func_wrap("[method]message.remove-metadata", |mut store, (this, key): (Resource<WasiMessagingMessage>, WasmStr)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.remove-metadata")? {
        return Err(wasmtime::Error::msg(err));
      }
      let key_str = key.to_str(&store)?.into_owned();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      entry.message.metadata.retain(|(k, _)| k != &key_str);
      let next_total = entry.message.encoded_byte_len();
      let _ = entry.reservation.try_resize(next_total);
      Ok(())
    })?;
    inst.func_wrap("[method]message.data", |mut store, (this,): (Resource<WasiMessagingMessage>,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.data")? {
        return Err(wasmtime::Error::msg(err));
      }
      let data = store.data().wasi_table.get(&this)?.message.data.clone();
      check_payload_len(store.data(), "messaging payload", data.len()).map_err(trap_msg_err)?;
      Ok((data,))
    })?;
    inst.func_wrap("[method]message.set-data", |mut store, (this, data): (Resource<WasiMessagingMessage>, WasmList<u8>)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:messaging/types@0.2.0-draft.message.set-data")? {
        return Err(wasmtime::Error::msg(err));
      }
      let bytes = lift_bounded_bytes(&store, &data, "messaging payload").map_err(trap_msg_err)?;
      let max = store.data().caller_context.max_payload_bytes();
      let entry = store.data_mut().wasi_table.get_mut(&this)?;
      let next_total = entry.message.encoded_byte_len().saturating_sub(entry.message.data.len()).saturating_add(bytes.len());
      if next_total > max {
        return Err(wasmtime::Error::msg(format!("messaging message ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
      }
      if !entry.reservation.try_resize(next_total) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      entry.message.data = bytes;
      Ok(())
    })?;
  }
  {
    let mut inst = linker.instance("wasi:messaging/producer@0.2.0-draft")?;
    inst.func_wrap_async("send", |mut store, (client, topic, message): (Resource<WasiMessagingClient>, WasmStr, Resource<WasiMessagingMessage>)| {
      let taken = try_trap_async!(take_message(store.data_mut(), message));
      charge_msg_async!(store, "wasi:messaging/producer@0.2.0-draft.send");
      let topic_str = try_msg_async!(try_trap_async!(lift_bounded_str(&store, &topic, "messaging topic")));
      try_msg_async!(validate_and_check_topic(store.data(), &topic_str));
      try_msg_async!(check_message_bounds(store.data(), &taken.message));
      let (conn_id, broker) = try_msg_async!(try_trap_async!(resolve_connected_client(store.data(), &client)));
      let WasiMessagingMessage { message: msg, reservation, .. } = taken;
      Box::new(async move {
        let _reservation = reservation;
        Ok((broker.publish(&conn_id, topic_str, msg).await.map_err(map_messaging_err),))
      })
    })?;
  }
  {
    let mut inst = linker.instance("wasi:messaging/request-reply@0.2.0-draft")?;
    inst.func_wrap_async("request", |mut store, (client, topic, message, options): (Resource<WasiMessagingClient>, WasmStr, Resource<WasiMessagingMessage>, Option<WitReqOpts>)| {
      let taken = try_trap_async!(take_message(store.data_mut(), message));
      charge_msg_async!(store, "wasi:messaging/request-reply@0.2.0-draft.request");
      let topic_str = try_msg_async!(try_trap_async!(lift_bounded_str(&store, &topic, "messaging topic")));
      try_msg_async!(validate_and_check_topic(store.data(), &topic_str));
      try_msg_async!(check_message_bounds(store.data(), &taken.message));
      let (conn_id, broker) = try_msg_async!(try_trap_async!(resolve_connected_client(store.data(), &client)));
      let opts = options.map(|o| BrokerRequestOptions { expected_replies: o.expected_replies, timeout_ms: o.timeout_ms });
      let WasiMessagingMessage { message: msg, reservation, .. } = taken;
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
      charge_msg_async!(store, "wasi:messaging/request-reply@0.2.0-draft.reply");
      try_msg_async!(check_message_bounds(store.data(), &taken_reply.message));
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
