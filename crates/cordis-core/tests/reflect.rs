use cordis_core::component::Component;
use cordis_core::context::Context;
use cordis_core::fiber::EffectOutput;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Waker};

struct CountingWake(AtomicUsize);
impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn wait_impl_released_deduplicates_wakers() {
    let root = Context::new();
    root.provide_named("svc", Arc::new(1u32)).unwrap();
    let impl_ = root
        .services()
        .get_impl_for_test("svc", false)
        .expect("service must be registered");

    let dep = root
        .use_component(Component::new(|_| Ok(EffectOutput::None)))
        .unwrap();
    impl_.add_dependent(dep);

    let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
    let mut cx = TaskContext::from_waker(&waker);
    let mut fut = impl_.wait_until_released();
    for _ in 0..100 {
        assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
    }
    assert_eq!(impl_.release_waiter_count(), 1);
}
