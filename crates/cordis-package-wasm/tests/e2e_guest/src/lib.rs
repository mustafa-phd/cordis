#![forbid(unsafe_code)]

//! End-to-end `cordis:plugin@1.0.0` Component Model guest fixture exercising
//! `apply`, `on-event`, `on-call`, `dispose`, and the 5 host imports
//! (`log`, `subscribe`, `emit`, `provide`, `call`) over binary `postcard`.

use std::cell::RefCell;

use cordis_package_sdk::{CordisPlugin, HostLogLevel, call, call_raw, decode, emit, emit_raw, encode, export_plugin, log, on, on_dispose, provide};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct E2eConfig {
  pub service_name: String,
  pub subscribe_topic: String,
  pub greeting: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoRequest {
  pub text: String,
  pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoResponse {
  pub message: String,
  pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCallRequest {
  pub service: String,
  pub method: String,
  pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmitRequest {
  pub topic: String,
  pub payload: Vec<u8>,
}

thread_local! {
  static RECEIVED_EVENTS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
}

pub struct E2eGuestPlugin;

impl CordisPlugin for E2eGuestPlugin {
  type Config = E2eConfig;

  fn apply(config: Self::Config) -> Result<(), String> {
    log(HostLogLevel::Info, &format!("e2e apply: {}", config.service_name));

    if !config.subscribe_topic.is_empty() {
      let topic = config.subscribe_topic.clone();
      let topic_rec = topic.clone();
      on(&topic, move |payload: Vec<u8>| {
        RECEIVED_EVENTS.with(|slot| slot.borrow_mut().push((topic_rec.clone(), payload)));
        Ok(())
      })?;
    }

    let svc_name = if config.service_name.is_empty() { "e2e".to_owned() } else { config.service_name };
    let greeting = if config.greeting.is_empty() { "hello".to_owned() } else { config.greeting };

    provide(&svc_name, move |method, payload| match method {
      "echo" => {
        let req: EchoRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = EchoResponse { message: format!("{greeting}:{}", req.text), count: req.count.saturating_add(1) };
        encode(&resp).map_err(|e| e.to_string())
      }
      "proxy_call" => {
        let req: ProxyCallRequest = decode(payload).map_err(|e| e.to_string())?;
        call_raw(&req.service, &req.method, &req.payload)
      }
      "emit_topic" => {
        let req: EmitRequest = decode(payload).map_err(|e| e.to_string())?;
        let delivered = emit_raw(&req.topic, &req.payload).map_err(|e| e.to_string())?;
        encode(&delivered).map_err(|e| e.to_string())
      }
      "take_events" => {
        let events = RECEIVED_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
        encode(&events).map_err(|e| e.to_string())
      }
      "typed_host_call" => {
        let req: EchoRequest = decode(payload).map_err(|e| e.to_string())?;
        let reply: EchoResponse = call("host_echo", "echo", &req)?;
        encode(&reply).map_err(|e| e.to_string())
      }
      "provide_service" => {
        let name: String = decode(payload).map_err(|e| e.to_string())?;
        let tag = greeting.clone();
        provide(&name, move |_m, p| {
          let mut out = format!("{tag}:").into_bytes();
          out.extend_from_slice(p);
          Ok(out)
        })?;
        Ok(Vec::new())
      }
      "render_fragment" => {
        use cordis_package_sdk::ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};

        let req: FragmentRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = FragmentResponse {
          slot_id: req.slot_id,
          head: vec![HeadElement::Meta { name: "x-plugin".to_owned(), content: req.plugin }],
          body: FragmentBody::Nodes(vec![HtmlNode::element("section").attr("class", "card").child(HtmlNode::element("p").child(format!("{greeting}:{}", req.path)))]),
        };
        encode(&resp).map_err(|e| e.to_string())
      }
      "spin_forever" => loop {
        core::hint::spin_loop();
      },
      "alloc_huge" => {
        let mut buf: Vec<u8> = Vec::new();
        buf.resize(64 * 1024 * 1024, 0xAB);
        Ok(vec![buf[0]])
      }
      other => Err(format!("unknown method: {other}")),
    })?;

    on_dispose(|| {
      let _ = emit("e2e:disposed", &"ok");
    });
    Ok(())
  }
}

export_plugin!(E2eGuestPlugin);
