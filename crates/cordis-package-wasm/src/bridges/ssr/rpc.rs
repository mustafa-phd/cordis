#[cfg(feature = "bridge-template")]
use super::{BlockingRenderGuard, HELPER_CALL_TIMEOUT, HelperReentryGuard, MAX_HELPER_NAME_LEN, TemplateHelperEntry, template_service_id};
use super::{HeadHookEntry, SlotRawBody, SsrBridge, SsrInner, SsrState, StoredSlotSource, in_ssr_render};
use crate::WasmRpcService;
use crate::bridges::{BridgeCleanupTarget, OwnedBridgeEntry, OwnedBridgeTable, encode_rpc_bounded, register_bridge_cleanup, remove_owned_entry};
#[cfg(feature = "bridge-template")]
use crate::wire::services::ssr::{RegisterTemplateHelperRequest, RegisterTemplateHelperResponse, RenderTemplateResponse, UnregisterTemplateHelperResponse};
use crate::wire::services::{
  SERVICE_SSR,
  ssr::{
    FragmentBody as SsrFragmentBody, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
    RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
  },
};
use cordis_core::lock::lock;
#[cfg(feature = "bridge-template")]
use std::collections::HashMap;
#[cfg(feature = "bridge-template")]
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, atomic::Ordering};

fn check_ssr_quota<T>(table: &OwnedBridgeTable<T>, owner: Option<u64>, global_max: usize, plugin_max: usize, kind: &str) -> Result<(), String> {
  if table.len() >= global_max {
    return Err(format!("global {kind} limit exceeded (max {global_max})"));
  }
  if table.count(owner) >= plugin_max {
    return Err(format!("{kind} limit exceeded (max {plugin_max})"));
  }
  Ok(())
}

struct SsrEntryOps<T, Resp> {
  plugin_max: usize,
  label: &'static str,
  kind: &'static str,
  table_ref: fn(&mut SsrInner) -> &mut OwnedBridgeTable<T>,
  global_max: fn(&SsrInner) -> usize,
  insert: fn(&mut SsrInner, &SsrState, u64, Option<u64>, T),
  remove: fn(&mut SsrInner, &SsrState, u64) -> Option<OwnedBridgeEntry<T>>,
  build_resp: fn(u64) -> Resp,
}
impl<T, Resp> Clone for SsrEntryOps<T, Resp> {
  fn clone(&self) -> Self {
    *self
  }
}
impl<T, Resp> Copy for SsrEntryOps<T, Resp> {}

fn register_ssr_entry<T: 'static, Resp: serde::Serialize>(
  bridge: &SsrBridge, caller: &crate::WasmRpcCallerContext, max_bytes: usize, ops: SsrEntryOps<T, Resp>, find_dedup: impl FnOnce(&SsrInner) -> Option<u64>,
  build_entry: impl FnOnce(&SsrInner) -> Result<T, String>,
) -> Result<Vec<u8>, String> {
  let (id, encoded) = {
    let mut g = lock(&bridge.state.inner);
    if caller.is_reapply()
      && let Some(existing_id) = find_dedup(&g)
    {
      drop(g);
      return encode_rpc_bounded(&(ops.build_resp)(existing_id), max_bytes);
    }
    let gmax = (ops.global_max)(&g);
    check_ssr_quota((ops.table_ref)(&mut g), caller.owner_id(), gmax, ops.plugin_max, ops.kind)?;
    let id = bridge.state.next_id.fetch_add(1, Ordering::Relaxed);
    let encoded = encode_rpc_bounded(&(ops.build_resp)(id), max_bytes)?;
    let entry = build_entry(&g)?;
    (ops.insert)(&mut g, &bridge.state, id, caller.owner_id(), entry);
    (id, encoded)
  };
  let cleanup_state = Arc::clone(&bridge.state);
  let remove = ops.remove;
  register_bridge_cleanup(BridgeCleanupTarget { ctx: caller.ctx(), state: &bridge.state, id, label: ops.label, kind: ops.kind }, ops.table_ref, move |g, id| remove(g, &cleanup_state, id), |_| {})?;
  Ok(encoded)
}

#[cfg(feature = "bridge-template")]
fn validate_helper_name(name: &str) -> Result<(), String> {
  let bytes = name.as_bytes();
  let valid = !bytes.is_empty()
    && bytes.len() <= MAX_HELPER_NAME_LEN
    && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
    && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    && !matches!(name, "true" | "false" | "null" | "props");
  if valid { Ok(()) } else { Err(format!("invalid template helper name `{name}`")) }
}

#[cfg(feature = "bridge-template")]
fn validate_helper_event_name(name: &str) -> Result<(), String> {
  let valid = !name.is_empty() && name.len() <= MAX_HELPER_NAME_LEN && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'));
  if valid { Ok(()) } else { Err(format!("invalid template helper event `{name}`")) }
}

#[cfg(feature = "bridge-template")]
fn require_template_helper_access(caller: &crate::WasmRpcCallerContext) -> Result<(cordis_core::Scoped<cordis_template::TemplateService>, Option<Arc<str>>), String> {
  caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
  let svc = caller.ctx().and_then(cordis_core::Context::get_service::<cordis_template::TemplateService>).ok_or_else(|| "template service is not registered".to_owned())?;
  if caller.is_host() {
    return Ok((svc, None));
  }
  let ns = svc.resolve_intercept().namespace.as_deref().and_then(cordis_template::TemplateService::normalize_namespace).ok_or_else(|| "TEMPLATE_NOT_FOUND".to_owned())?;
  Ok((svc, Some(Arc::from(ns))))
}

#[cfg(feature = "bridge-template")]
fn register_template_helper_entry(bridge: &SsrBridge, caller: &crate::WasmRpcCallerContext, max_bytes: usize, req: RegisterTemplateHelperRequest) -> Result<Vec<u8>, String> {
  validate_helper_name(&req.helper_name)?;
  validate_helper_event_name(&req.event_name)?;
  let (svc, namespace) = require_template_helper_access(caller)?;
  let handle_slot = caller.plugin_handle().cloned().ok_or_else(|| "template helper requires a WASM plugin handle".to_owned())?;
  let (helper_name, event_name) = (Arc::<str>::from(req.helper_name), Arc::<str>::from(req.event_name));
  let scope_key = (template_service_id(&svc), namespace.clone(), Arc::clone(&helper_name));
  register_ssr_entry(
    bridge,
    caller,
    max_bytes,
    SsrEntryOps {
      plugin_max: caller.max_template_helpers_per_plugin(),
      label: "ssr:template-helper",
      kind: "template helper",
      table_ref: |g| &mut g.template_helpers,
      global_max: |g| g.max_global_template_helpers,
      insert: SsrInner::insert_template_helper,
      remove: SsrInner::remove_template_helper,
      build_resp: |helper_id| RegisterTemplateHelperResponse { helper_id },
    },
    |g| g.template_helper_dedup.get(&(caller.owner_id(), scope_key.clone(), Arc::clone(&event_name))).copied(),
    |g| {
      if g.template_helpers_by_name.contains_key(&scope_key) {
        return Err(format!("template helper `{helper_name}` is already registered"));
      }
      let rt_handle = tokio::runtime::Handle::current();
      let (ev_call, payload_limit) = (Arc::clone(&event_name), max_bytes.min(cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES));
      let handler = move |req_bytes: &[u8]| {
        if req_bytes.len() > payload_limit {
          return Err(format!("template helper request payload ({} bytes) exceeds maximum allowed ({payload_limit} bytes)", req_bytes.len()));
        }
        let _guard = HelperReentryGuard::enter()?;
        let handle = handle_slot.get().ok_or_else(|| "template helper plugin is no longer loaded".to_owned())?;
        let (in_blocking_render, tl_stack) = super::BLOCKING_RENDER_CTX.with(|cell| {
          let b = cell.borrow();
          (b.is_some(), b.as_ref().and_then(Clone::clone))
        });
        let inherited_stack = crate::runtime::current_active_plugin_stack().or(tl_stack);
        let run_direct = || {
          rt_handle.block_on(async {
            tokio::time::timeout(
              HELPER_CALL_TIMEOUT,
              crate::runtime::with_inherited_plugin_stack(inherited_stack, super::IN_SSR_RENDER.scope(true, handle.call_service_bytes(SERVICE_SSR, &ev_call, req_bytes))),
            )
            .await
          })
        };
        let outcome = if in_blocking_render || tokio::runtime::Handle::try_current().is_err() {
          run_direct()
        } else {
          // External `tokio::task::spawn_blocking` threads (such as `cordis-template`'s `mount_template_route`)
          // have `Handle::try_current().is_ok()` without `BlockingRenderGuard`, yet Tokio permits direct
          // `Handle::block_on` on them. Tokio async worker threads panic immediately inside `enter_runtime`.
          std::panic::catch_unwind(std::panic::AssertUnwindSafe(run_direct)).map_err(|_| "WASM template helper cannot block a Tokio async worker thread".to_owned())?
        };
        let resp = outcome.map_err(|_| "template helper call timed out".to_owned())?.map_err(|e| e.to_string())?;
        if resp.len() > payload_limit {
          return Err(format!("template helper response payload ({} bytes) exceeds maximum allowed ({payload_limit} bytes)", resp.len()));
        }
        Ok(resp)
      };
      match namespace.as_deref() {
        Some(ns) => svc.try_register_scoped_postcard_host_fn(ns, helper_name.as_ref(), payload_limit, handler)?,
        None => svc.try_register_postcard_host_fn(helper_name.as_ref(), payload_limit, handler)?,
      }
      Ok(TemplateHelperEntry { namespace: namespace.clone(), helper_name: Arc::clone(&helper_name), event_name: Arc::clone(&event_name), template_service: svc })
    },
  )
}

#[cfg(feature = "bridge-template")]
fn redact_props_decode_err(err: &cordis_integrity::codec::PostcardDecodeError) -> &'static str {
  match err {
    cordis_integrity::codec::PostcardDecodeError::Postcard(_) => "template props decode error",
    cordis_integrity::codec::PostcardDecodeError::TrailingBytes { .. } => "template props trailing bytes rejected",
    cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. } => "template props payload too large",
    cordis_integrity::codec::PostcardDecodeError::DepthExceeded { .. } => "template props nesting depth exceeded",
  }
}

pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_SSR, move |caller, method, payload| {
    let (bridge, caller, method) = (bridge.clone(), caller.clone(), method.to_owned());
    Box::pin(async move {
      let max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "ssr", method.as_str(), payload, max_bytes;
        "register_head_hook" (req: RegisterHeadHookRequest) => {
          let event_name: Arc<str> = Arc::from(req.event_name);
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            SsrEntryOps {
              plugin_max: caller.max_head_hooks_per_plugin(),
              label: "ssr:head-hook",
              kind: "head hook",
              table_ref: |g| &mut g.head_hooks,
              global_max: |g| g.max_global_head_hooks,
              insert: SsrInner::insert_head_hook,
              remove: SsrInner::remove_head_hook,
              build_resp: |hook_id| RegisterHeadHookResponse { hook_id },
            },
            |g| g.head_hook_dedup.get(&(caller.owner_id(), req.priority, Arc::clone(&event_name))).copied(),
            |_| Ok(HeadHookEntry { priority: req.priority, event_name: Arc::clone(&event_name), handle_slot: caller.plugin_handle().cloned(), trusted: caller.is_trusted() }),
          )
        },
        "unregister_head_hook" (req: UnregisterHeadHookRequest) -> {
          let state = Arc::clone(&bridge.state);
          Ok::<_, String>(UnregisterHeadHookResponse {
            removed: remove_owned_entry(&bridge.state, req.hook_id, &caller, |g| &g.head_hooks, move |g, id| SsrInner::remove_head_hook(g, &state, id), |_| {}),
          })
        },
        "register_slot_provider" (req: RegisterSlotProviderRequest) => {
          let max_slot_bytes = bridge.state.max_rendered_slot_bytes.load(Ordering::Acquire).min(max_bytes);
          if let SlotProviderSource::Text(ref text) = req.source && text.len() > max_slot_bytes {
            return Err(format!("slot provider text payload ({} bytes) exceeds maximum allowed ({max_slot_bytes} bytes)", text.len()));
          }
          let (slot_name, source) = (Arc::<str>::from(req.slot_name), StoredSlotSource::from(req.source));
          register_ssr_entry(
            &bridge,
            &caller,
            max_bytes,
            SsrEntryOps {
              plugin_max: caller.max_slot_providers_per_plugin(),
              label: "ssr:slot-provider",
              kind: "slot provider",
              table_ref: |g| &mut g.slot_providers,
              global_max: |g| g.max_global_slot_providers,
              insert: SsrInner::insert_slot_provider,
              remove: SsrInner::remove_slot_provider,
              build_resp: |slot_id| RegisterSlotProviderResponse { slot_id },
            },
            |g| g.slot_provider_dedup.get(&(caller.owner_id(), req.priority, Arc::clone(&slot_name), source.clone())).copied(),
            |_| Ok(super::SlotProviderEntry { priority: req.priority, slot_name: Arc::clone(&slot_name), source: source.clone(), handle_slot: caller.plugin_handle().cloned() }),
          )
        },
        "unregister_slot_provider" (req: UnregisterSlotProviderRequest) -> {
          let state = Arc::clone(&bridge.state);
          Ok::<_, String>(UnregisterSlotProviderResponse {
            removed: remove_owned_entry(&bridge.state, req.slot_id, &caller, |g| &g.slot_providers, move |g, id| SsrInner::remove_slot_provider(g, &state, id), |_| {}),
          })
        },
        "register_template_helper" (req: crate::wire::services::ssr::RegisterTemplateHelperRequest) => {
          #[cfg(feature = "bridge-template")]
          { register_template_helper_entry(&bridge, &caller, max_bytes, req) }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template helpers are not enabled in this build".into()) }
        },
        "unregister_template_helper" (req: crate::wire::services::ssr::UnregisterTemplateHelperRequest) => {
          #[cfg(feature = "bridge-template")]
          {
            let _ = require_template_helper_access(&caller)?;
            let state = Arc::clone(&bridge.state);
            let removed = remove_owned_entry(
              &bridge.state,
              req.helper_id,
              &caller,
              |g| &g.template_helpers,
              move |g, id| SsrInner::remove_template_helper(g, &state, id),
              |_| {},
            );
            encode_rpc_bounded(&UnregisterTemplateHelperResponse { removed }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template helpers are not enabled in this build".into()) }
        },
        "render_fragment" (req: RenderFragmentRequest) => {
          if in_ssr_render() { return Err("re-entrant SSR render_fragment call is forbidden".to_owned()); }
          let (slot_res, head) = futures_util::future::join(bridge.render_slot_raw(&req.fragment, &req.props), bridge.collect_head_elements(&req.path, &req.fragment)).await;
          let body = match slot_res {
            Ok(None) => SsrFragmentBody::Text(req.path.clone()),
            Ok(Some((SlotRawBody::Text(text), _))) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
            Ok(Some((SlotRawBody::Nodes(nodes), _))) => SsrFragmentBody::Nodes(nodes),
            Ok(Some((SlotRawBody::Error(err), _))) => SsrFragmentBody::Error(err),
            Err(err) => SsrFragmentBody::Error(err.to_string()),
          };
          encode_rpc_bounded(&RenderFragmentResponse { head, body }, max_bytes)
        },
        "render_template" (req: RenderTemplateRequest) => {
          if in_ssr_render() { return Err("re-entrant SSR render_template call is forbidden".to_owned()); }
          #[cfg(feature = "bridge-template")]
          {
            caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
            let svc = caller.ctx().and_then(cordis_core::Context::get_service::<cordis_template::TemplateService>).ok_or_else(|| "template service is not registered".to_owned())?;
            if !caller.is_host() && svc.resolve_intercept().namespace.is_none() { return Err("TEMPLATE_NOT_FOUND".to_owned()); }
            let props_limit = max_bytes.min(cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES);
            let props = if req.props.is_empty() {
              HashMap::new()
            } else {
              cordis_integrity::codec::decode_postcard_with_limits::<HashMap<String, cordis_template::TemplateValue>>(&req.props, props_limit, crate::wire::codec::DEFAULT_MAX_WIRE_DEPTH)
                .map_err(|e| redact_props_decode_err(&e).to_owned())?
            };
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop { fn drop(&mut self) { self.0.store(true, Ordering::Release) } }
            let permit = svc.acquire_render_permit().await.map_err(|e| e.redacted_message().to_owned())?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let caller_stack = crate::runtime::current_active_plugin_stack();
            let tpl_req = cordis_template::TemplateRequest { path: req.template_id, props };
            let render_fut = cordis_template::TemplateService::render_scoped_with_permit_and_cancel_with_scope(&svc, caller.ctx(), tpl_req, permit, Arc::clone(&cancel), move || {
              BlockingRenderGuard::enter(caller_stack)
            });
            let rendered = match svc.render_timeout() {
              Some(render_timeout) => tokio::time::timeout(render_timeout, render_fut)
                .await
                .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?,
              None => render_fut.await,
            }
            .map_err(|e| e.redacted_message().to_owned())?;
            encode_rpc_bounded(&RenderTemplateResponse { html: rendered.html, nonce: rendered.nonce }, max_bytes)
          }
          #[cfg(not(feature = "bridge-template"))]
          { let _ = req; Err("template rendering is not enabled in this build".into()) }
        }
      }
    })
  })
}
