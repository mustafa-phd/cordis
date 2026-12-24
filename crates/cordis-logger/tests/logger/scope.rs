use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use cordis_logger::{Exporter, ExporterConfig, LoggerLevel, LoggerService, Message};

use crate::common::{RecordingExporter, service_clean};

fn block_on<F: Future>(fut: F) -> F::Output {
  let mut fut = Box::pin(fut);
  let mut cx = Context::from_waker(Waker::noop());
  loop {
    if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
      return out;
    }
  }
}

#[test]
fn logger_service_implements_cordis_core_service_and_scoped_exporter_disposal() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::{Component, Context, EffectOutput, Inject, Service};

  struct FlushTracker(RecordingExporter, AtomicUsize);
  impl FlushTracker {
    fn new() -> Self {
      Self(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())), AtomicUsize::new(0))
    }
    fn flushes(&self) -> usize {
      self.1.load(Ordering::Acquire)
    }
  }
  impl Exporter for FlushTracker {
    fn config(&self) -> ExporterConfig {
      self.0.config()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.0.export(msg)
    }
    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      self.0.export_shared(msg)
    }
    fn flush(&self) {
      self.1.fetch_add(1, Ordering::AcqRel);
    }
  }

  assert_eq!(<LoggerService as Service>::NAME, "std:logger");
  let root = Context::new();
  let svc = Arc::new(service_clean());
  let _prov = root.provide(Arc::clone(&svc)).unwrap();

  let (fiber_exp, explicit_exp) = (Arc::new(FlushTracker::new()), Arc::new(FlushTracker::new()));
  let (disp_slot, ctx_slot) = (Arc::new(std::sync::Mutex::new(None)), Arc::new(std::sync::Mutex::new(None)));
  let (fe, ee, ds, cs) = (Arc::clone(&fiber_exp), Arc::clone(&explicit_exp), Arc::clone(&disp_slot), Arc::clone(&ctx_slot));

  let comp = Component::new(move |ctx: Context| {
    let resolved = ctx.service::<LoggerService>()?;
    let named = ctx.get_named::<LoggerService>("std:logger").unwrap();
    assert_eq!(resolved.sequence_number(), named.sequence_number());
    let _fiber_bound = resolved.register_exporter_scoped(&ctx, Arc::clone(&fe) as _)?;
    *ds.lock().unwrap() = Some(resolved.register_exporter_scoped(&ctx, Arc::clone(&ee) as _)?);
    *cs.lock().unwrap() = Some(ctx);
    Ok(EffectOutput::None)
  })
  .with_name("logger-plugin")
  .with_inject(Inject::empty().require::<LoggerService>());

  let fiber = root.use_component(comp).unwrap();
  block_on(root.flush());
  let log = svc.logger("core:test");
  log.info(vec!["active".into()]);
  assert_eq!((fiber_exp.0.len(), explicit_exp.0.len(), fiber_exp.flushes(), explicit_exp.flushes()), (1, 1, 0, 0));

  disp_slot.lock().unwrap().take().unwrap().dispose_sync().unwrap();
  log.info(vec!["after-explicit".into()]);
  assert_eq!((explicit_exp.flushes(), explicit_exp.0.len(), fiber_exp.flushes(), fiber_exp.0.len()), (1, 1, 0, 2));

  block_on(fiber.dispose()).unwrap();
  log.info(vec!["after-fiber".into()]);
  assert_eq!((fiber_exp.flushes(), explicit_exp.flushes(), fiber_exp.0.len()), (1, 1, 2));
  assert!(!svc.has_external_exporter());

  let stale_ctx = ctx_slot.lock().unwrap().take().unwrap();
  let late = Arc::new(FlushTracker::new());
  assert!(svc.register_exporter_scoped(&stale_ctx, Arc::clone(&late) as _).is_err());
  assert!(!svc.has_external_exporter() && late.flushes() == 0);
}
