use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::Context;
use cordis_logger::{Exporter, LogHook, LogProcessor, LogValue, LoggerLevel, LoggerService, Message};

use crate::common::{RecordingExporter, strip_console};

struct EnrichAndRedactProcessor {
  tag: &'static str,
  drop_prefix: Option<&'static str>,
}

impl LogProcessor for EnrichAndRedactProcessor {
  fn on_emit(&self, message: &mut Message) -> bool {
    if let Some(prefix) = self.drop_prefix
      && message.args.first().and_then(LogValue::as_str).is_some_and(|s| s.starts_with(prefix))
    {
      return false;
    }
    message.bindings.insert("processor_tag", LogValue::from(self.tag));
    for arg in &mut message.args {
      if let LogValue::String(s) = arg
        && s.contains("secret")
      {
        *s = s.replace("secret", "[REDACTED]");
      }
    }
    true
  }
}

#[test]
fn processor_enriches_redacts_and_drops_records_before_export_and_ring_buffer() {
  let svc = LoggerService::with_buffer_capacity(16).with_processor(Arc::new(EnrichAndRedactProcessor { tag: "v1", drop_prefix: Some("DROP:") }));
  strip_console(&svc);

  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(exp.clone());

  let log = svc.logger("app:auth");
  log.info(vec!["hello secret world".into()]);
  log.info(vec!["DROP: sensitive event".into()]);
  log.warn(vec!["plain warning".into()]);

  let exported = exp.snapshot();
  assert_eq!(exported.len(), 2, "dropped record must not reach exporters");
  assert_eq!(exported[0].args[0].as_str(), Some("hello [REDACTED] world"));
  assert_eq!(exported[0].bindings.get("processor_tag").and_then(LogValue::as_str), Some("v1"));
  assert_eq!(exported[1].args[0].as_str(), Some("plain warning"));
  assert_eq!(exported[1].bindings.get("processor_tag").and_then(LogValue::as_str), Some("v1"));

  let history = svc.history();
  assert_eq!(history.len(), 2, "dropped record must not enter history ring buffer");
  assert_eq!(history[0].args[0].as_str(), Some("hello [REDACTED] world"));
  assert_eq!(history[0].bindings.get("processor_tag").and_then(LogValue::as_str), Some("v1"));
}

#[test]
fn chained_processors_and_hooks_execute_in_order_and_short_circuit_on_drop() {
  struct OrderProcessor {
    label: &'static str,
    keep: bool,
    order: Arc<Mutex<Vec<&'static str>>>,
  }
  impl LogProcessor for OrderProcessor {
    fn on_emit(&self, message: &mut Message) -> bool {
      self.order.lock().unwrap().push(self.label);
      message.bindings.insert("last_proc", LogValue::from(self.label));
      self.keep
    }
  }

  let order = Arc::new(Mutex::new(Vec::new()));
  let observed = Arc::new(AtomicUsize::new(0));
  let obs_clone = Arc::clone(&observed);
  let hook: LogHook = Arc::new(move |msg: &Message| {
    assert_eq!(msg.bindings.get("last_proc").and_then(LogValue::as_str), Some("p1"));
    obs_clone.fetch_add(1, Ordering::Relaxed);
  });

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(exp.clone());

  let p1_id = svc.register_processor(Arc::new(OrderProcessor { label: "p1", keep: true, order: Arc::clone(&order) }));
  let hook_id = svc.register_hook(hook);
  let p2_id = svc.register_processor(Arc::new(OrderProcessor { label: "p2", keep: false, order: Arc::clone(&order) }));
  let p3_id = svc.register_processor(Arc::new(OrderProcessor { label: "p3", keep: true, order: Arc::clone(&order) }));

  let log = svc.logger("chain");
  log.info(vec!["blocked-by-p2".into()]);
  assert_eq!(*order.lock().unwrap(), vec!["p1", "p2"], "p3 must not run after p2 returns false");
  assert_eq!(observed.load(Ordering::Relaxed), 1);
  assert_eq!(exp.len(), 0);

  assert!(svc.remove_processor(p2_id));
  assert!(!svc.remove_processor(p2_id));
  order.lock().unwrap().clear();

  log.info(vec!["passes-all".into()]);
  assert_eq!(*order.lock().unwrap(), vec!["p1", "p3"]);
  assert_eq!(observed.load(Ordering::Relaxed), 2);
  let msgs = exp.snapshot();
  assert_eq!(msgs.len(), 1);
  assert_eq!(msgs[0].bindings.get("last_proc").and_then(LogValue::as_str), Some("p3"));

  assert!(svc.remove_hook(hook_id));
  assert!(svc.remove_processor(p1_id));
  assert!(svc.remove_processor(p3_id));
  log.info(vec!["no-processors".into()]);
  assert_eq!(observed.load(Ordering::Relaxed), 2);
  assert_eq!(exp.len(), 2);
}

#[test]
fn processor_reentrancy_guard_prevents_infinite_recursion_and_reports_bypass_hooks() {
  struct ReentrantProcessor {
    svc: LoggerService,
    calls: Arc<AtomicUsize>,
  }
  impl LogProcessor for ReentrantProcessor {
    fn on_emit(&self, message: &mut Message) -> bool {
      self.calls.fetch_add(1, Ordering::Relaxed);
      self.svc.logger("reentrant").info(vec!["nested-from-processor".into()]);
      message.bindings.insert("enriched", LogValue::Bool(true));
      true
    }
  }

  struct FailingExporter;
  impl Exporter for FailingExporter {
    fn export(&self, _message: &Message) -> Result<(), String> {
      Err("boom-exporter".to_owned())
    }
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(exp.clone());
  svc.register_exporter(Arc::new(FailingExporter));

  let calls = Arc::new(AtomicUsize::new(0));
  let proc_id = svc.register_processor(Arc::new(ReentrantProcessor { svc: svc.clone(), calls: Arc::clone(&calls) }));

  svc.logger("outer").info(vec!["trigger".into()]);
  // Processor ran exactly once for "trigger"; the nested log bypassed processors and internal failure report bypassed processors.
  assert_eq!(calls.load(Ordering::Relaxed), 1);

  let msgs = exp.snapshot();
  assert!(msgs.iter().any(|m| m.name.as_ref() == "reentrant" && m.bindings.get("enriched").is_none()));
  assert!(msgs.iter().any(|m| m.name.as_ref() == "outer" && m.bindings.get("enriched") == Some(&LogValue::Bool(true))));
  assert!(msgs.iter().any(|m| m.name.as_ref() == "logger" && m.args.first().and_then(LogValue::as_str) == Some("boom-exporter") && m.bindings.get("enriched").is_none()));

  assert!(svc.remove_processor(proc_id));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn scoped_context_processor_and_hook_dispose_cleanly() {
  let ctx = Context::new();
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(exp.clone());

  let hook_hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hook_hits);
  let d_proc = svc.processor(&ctx, Arc::new(EnrichAndRedactProcessor { tag: "scoped", drop_prefix: None })).unwrap();
  let d_hook = svc
    .hook(
      &ctx,
      Arc::new(move |_| {
        h.fetch_add(1, Ordering::Relaxed);
      }),
    )
    .unwrap();

  let log = svc.logger("scoped");
  log.info(vec!["inside-scope".into()]);
  assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
  assert_eq!(exp.snapshot()[0].bindings.get("processor_tag").and_then(LogValue::as_str), Some("scoped"));

  d_proc.dispose().await.unwrap();
  d_hook.dispose().await.unwrap();

  log.info(vec!["outside-scope".into()]);
  assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
  assert_eq!(exp.snapshot()[1].bindings.get("processor_tag"), None);
}
