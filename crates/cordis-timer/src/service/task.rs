use super::handle::{FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, FLAG_TRIGGER, NONE_TS, ScheduleMeta, TimerHandle, TimerKind, TimerState};
use super::{is_context_live, poll_chunk, sleep_until_or_wake};
use cordis_core::{Context, CoreError, lock::lock};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, atomic::*};
use std::{any::Any, future::Future, pin::pin, task::Poll, time::Duration};
use tokio::{runtime::Handle, sync::Notify, time::Instant};

fn finish_terminal(st: &TimerState, mask: u8) {
  st.flags.fetch_or(mask, Ordering::AcqRel);
  st.next_run_ms.store(NONE_TS, Ordering::Release);
}

async fn wait_next_fire(st: &TimerState, ctx: &Context) -> Result<Option<i64>, u8> {
  loop {
    ret_if!(st.is_cancelled() || !is_context_live(ctx), Err(FLAG_FINISHED | FLAG_CANCELLED));
    ret_if!(st.flags.fetch_and(!FLAG_TRIGGER, Ordering::AcqRel) & FLAG_TRIGGER != 0, Ok(None));
    let step = if st.has_flag(FLAG_PAUSED) {
      Ok(None)
    } else {
      let w = &mut *lock(&st.wait);
      poll_chunk(Instant::now(), &mut w.0, &mut w.1).map(Some).ok_or_else(|| if matches!(st.meta, ScheduleMeta::Cron(_)) && w.2.is_none() { Err(FLAG_FINISHED) } else { Ok(w.2) })
    };
    let Ok(dl) = step else { return step.unwrap_err() };
    sleep_until_or_wake(dl, &st.signal, &st.notify, || st.is_cancelled() || !is_context_live(ctx) || st.has_flag(FLAG_TRIGGER) || (dl.is_some() == st.has_flag(FLAG_PAUSED))).await;
  }
}

async fn run_cancellable<Fut: Future<Output = ()>>(fut: Fut, st: &TimerState, ctx: &Context) -> Result<bool, Box<dyn Any + Send>> {
  let (mut fut, mut aborted, mut notified) = (pin!(fut), pin!(st.signal.aborted()), pin!(st.notify.notified()));
  std::future::poll_fn(|cx| {
    let _ = notified.as_mut().poll(cx);
    ret_if!(st.is_cancelled() || !is_context_live(ctx) || aborted.as_mut().poll(cx).is_ready(), Poll::Ready(Ok(false)));
    match catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
      Ok(Poll::Ready(())) => Poll::Ready(Ok(true)),
      Ok(Poll::Pending) => {
        if st.is_cancelled() || !is_context_live(ctx) {
          Poll::Ready(Ok(false))
        } else {
          Poll::Pending
        }
      }
      Err(p) => Poll::Ready(Err(p)),
    }
  })
  .await
}

pub(super) fn spawn_timer<F: FnMut() -> Option<Fut> + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
  ctx: &Context, kind: TimerKind, meta: ScheduleMeta, delay: Option<Duration>, label: &'static str, mut next_fut: F,
) -> TimerHandle {
  let signal = ctx.fiber().signal();
  let (Ok(rt), true) = (Handle::try_current(), !signal.is_aborted() && is_context_live(ctx)) else { return TimerHandle(None) };
  let (now, now_ms) = (Instant::now(), cordis_core::now_epoch_ms() as i64);
  let wait = meta.target(now, now_ms, delay.ok_or(now_ms));
  let state = Arc::new(TimerState {
    kind,
    flags: AtomicU8::new(0),
    next_run_ms: AtomicI64::new(wait.2.unwrap_or(NONE_TS)),
    previous_run_ms: AtomicI64::new(NONE_TS),
    runs: AtomicU64::new(0),
    origin: (now, now_ms),
    meta,
    wait: Mutex::new(wait),
    notify: Notify::new(),
    signal,
  });
  let (st, ctx) = (Arc::clone(&state), ctx.clone());
  rt.spawn(async move {
    loop {
      let Ok(due_ms) = wait_next_fire(&st, &ctx).await.map_err(|mask| finish_terminal(&st, mask)) else { return };
      if st.kind == TimerKind::After {
        st.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
        st.next_run_ms.store(NONE_TS, Ordering::Release);
      }
      st.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel);
      let outcome = match catch_unwind(AssertUnwindSafe(&mut next_fut)) {
        Ok(Some(f)) => run_cancellable(f, &st, &ctx).await,
        Ok(None) => return finish_terminal(&st, FLAG_FINISHED),
        Err(p) => Err(p),
      };
      st.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
      match outcome {
        Ok(true) => {
          st.previous_run_ms.store(st.now_ms(Instant::now()), Ordering::Release);
          st.runs.fetch_add(1, Ordering::AcqRel);
        }
        Ok(false) => return finish_terminal(&st, FLAG_FINISHED | FLAG_CANCELLED),
        Err(p) => {
          ctx.report_error(CoreError::from_panic(p, label));
          ret_if!(st.kind == TimerKind::After, finish_terminal(&st, FLAG_FINISHED | FLAG_CANCELLED));
        }
      }
      ret_if!(st.kind == TimerKind::After, finish_terminal(&st, FLAG_FINISHED));
      ret_if!(st.is_cancelled() || !is_context_live(&ctx), finish_terminal(&st, FLAG_FINISHED | FLAG_CANCELLED));
      let mut w = lock(&st.wait);
      if !st.has_flag(FLAG_PAUSED) {
        let now = Instant::now();
        let now_ms = st.now_ms(now);
        *w = st.meta.target(now, now_ms, Err(due_ms.map_or(now_ms, |t| now_ms.max(t))));
        st.next_run_ms.store(w.2.unwrap_or(NONE_TS), Ordering::Release);
      }
    }
  });
  TimerHandle(Some(state))
}
