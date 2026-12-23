//! SSR head-hook, slot-provider, fragment, and template `postcard` RPC adapter.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::lock::lock;
use cordis_package_wasm::{
  RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest,
  RenderTemplateResponse, SERVICE_SSR, SlotProviderSource, SsrFragmentBody, SsrHeadElement, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest,
  UnregisterSlotProviderResponse, WasmPluginHandleSlot, WasmRpcService,
};
use cordis_ssr::{escape_text, sanitize_url_attr, write_escaped_attr, write_escaped_style};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct HeadHookEntry {
  owner_id: Option<u64>,
  event_name: String,
  handle_slot: Option<WasmPluginHandleSlot>,
}

struct SlotProviderEntry {
  owner_id: Option<u64>,
  slot_name: String,
  source: SlotProviderSource,
  handle_slot: Option<WasmPluginHandleSlot>,
}

#[derive(Default)]
struct SsrInner {
  head_hooks: HashMap<u64, HeadHookEntry>,
  slot_providers: HashMap<u64, SlotProviderEntry>,
}

#[derive(Clone, Default)]
pub struct SsrBridge {
  inner: Arc<Mutex<SsrInner>>,
  next_id: Arc<AtomicU64>,
}

impl SsrBridge {
  pub fn new() -> Self {
    Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
  }

  pub fn head_hook_count(&self) -> usize {
    lock(&self.inner).head_hooks.len()
  }

  pub fn slot_provider_count(&self) -> usize {
    lock(&self.inner).slot_providers.len()
  }

  pub fn render_head_elements(elements: &[SsrHeadElement]) -> String {
    let mut out = String::new();
    for el in elements {
      match el {
        SsrHeadElement::Meta { name, content } => {
          out.push_str("<meta name=\"");
          write_escaped_attr(name, &mut out);
          out.push_str("\" content=\"");
          write_escaped_attr(content, &mut out);
          out.push_str("\">");
        }
        SsrHeadElement::Link { rel, href } => {
          out.push_str("<link rel=\"");
          write_escaped_attr(rel, &mut out);
          out.push_str("\" href=\"");
          let safe_href = sanitize_url_attr(href);
          write_escaped_attr(&safe_href, &mut out);
          out.push_str("\">");
        }
        SsrHeadElement::Style(css) => {
          out.push_str("<style>");
          write_escaped_style(css, &mut out);
          out.push_str("</style>");
        }
      }
    }
    out
  }

  pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
    let hooks: Vec<(String, WasmPluginHandleSlot)> = {
      let g = lock(&self.inner);
      g.head_hooks.values().filter_map(|h| h.handle_slot.clone().map(|s| (h.event_name.clone(), s))).collect()
    };
    let mut out = Vec::new();
    for (ev, slot) in hooks {
      if let Some(handle) = slot.get()
        && let Ok(els) = handle.call_service_typed::<(&str, &str), Vec<SsrHeadElement>>(SERVICE_SSR, &ev, &(path, title)).await
      {
        out.extend(els);
      }
    }
    out
  }

  pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
    let entry = {
      let g = lock(&self.inner);
      g.slot_providers.values().find(|p| p.slot_name == slot_name).map(|p| (p.source.clone(), p.handle_slot.clone()))
    }?;
    match entry.0 {
      SlotProviderSource::Text(text) => Some(escape_text(&text).into_owned()),
      SlotProviderSource::Event(event_name) => {
        let handle = entry.1?.get()?;
        let text: String = handle.call_service_typed(SERVICE_SSR, &event_name, &(slot_name, props)).await.ok()?;
        Some(escape_text(&text).into_owned())
      }
    }
  }
}

pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_SSR, move |caller, method, payload| {
    let bridge = bridge.clone();
    let caller = caller.clone();
    let method = method.to_owned();
    Box::pin(async move {
      match method.as_str() {
        "register_head_hook" => {
          let req: RegisterHeadHookRequest = decode_rpc(&payload)?;
          let mut g = lock(&bridge.inner);
          let owned = g.head_hooks.values().filter(|h| h.owner_id == caller.owner_id()).count();
          if owned >= caller.max_head_hooks_per_plugin() {
            return Err(format!("head hook limit exceeded (max {})", caller.max_head_hooks_per_plugin()));
          }
          let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
          g.head_hooks.insert(id, HeadHookEntry { owner_id: caller.owner_id(), event_name: req.event_name, handle_slot: caller.plugin_handle().cloned() });
          encode_rpc(&RegisterHeadHookResponse { hook_id: id })
        }
        "unregister_head_hook" => {
          let req: UnregisterHeadHookRequest = decode_rpc(&payload)?;
          let mut g = lock(&bridge.inner);
          let removed = if g.head_hooks.get(&req.hook_id).is_some_and(|h| caller.is_host() || h.owner_id == caller.owner_id()) { g.head_hooks.remove(&req.hook_id).is_some() } else { false };
          encode_rpc(&UnregisterHeadHookResponse { removed })
        }
        "register_slot_provider" => {
          let req: RegisterSlotProviderRequest = decode_rpc(&payload)?;
          let mut g = lock(&bridge.inner);
          let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
          g.slot_providers.insert(id, SlotProviderEntry { owner_id: caller.owner_id(), slot_name: req.slot_name, source: req.source, handle_slot: caller.plugin_handle().cloned() });
          encode_rpc(&RegisterSlotProviderResponse { slot_id: id })
        }
        "unregister_slot_provider" => {
          let req: UnregisterSlotProviderRequest = decode_rpc(&payload)?;
          let mut g = lock(&bridge.inner);
          let removed = if g.slot_providers.get(&req.slot_id).is_some_and(|p| caller.is_host() || p.owner_id == caller.owner_id()) { g.slot_providers.remove(&req.slot_id).is_some() } else { false };
          encode_rpc(&UnregisterSlotProviderResponse { removed })
        }
        "render_fragment" => {
          let req: RenderFragmentRequest = decode_rpc(&payload)?;
          let body = match bridge.render_slot(&req.fragment, &req.props).await {
            Some(escaped) => SsrFragmentBody::Markup(escaped),
            None => SsrFragmentBody::Text(escape_text(&req.path).into_owned()),
          };
          let head = bridge.collect_head_elements(&req.path, &req.fragment).await;
          encode_rpc(&RenderFragmentResponse { head, body })
        }
        "render_template" => {
          let req: RenderTemplateRequest = decode_rpc(&payload)?;
          #[cfg(feature = "template")]
          {
            let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).map(|s| s.into_inner()).unwrap_or_else(|| Arc::new(cordis_template::TemplateService::new()));
            let props: HashMap<String, cordis_template::TemplateValue> = if req.props.is_empty() { HashMap::new() } else { decode_rpc(&req.props)? };
            let resp = svc.render(&req.template_id, &props).map_err(|e| e.to_string())?;
            encode_rpc(&RenderTemplateResponse { html: resp.html })
          }
          #[cfg(not(feature = "template"))]
          {
            let _ = req;
            Err("template rendering is not enabled in this build".into())
          }
        }
        other => Err(format!("unknown ssr method \"{other}\"")),
      }
    })
  })
}
