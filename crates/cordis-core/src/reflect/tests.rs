use crate::context::Context;
use crate::fiber::EffectOutput;
use crate::lock::lock;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Waker};

struct CountingWake(std::sync::atomic::AtomicUsize);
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
        .inner
        .root
        .services
        .get_impl(&root, "svc", false)
        .expect("service must be registered");

    let dep = root
        .use_component(crate::component::Component::new(|_| Ok(EffectOutput::None)))
        .unwrap();
    impl_.add_dependent(dep);

    let waker = Waker::from(Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(
        0,
    ))));
    let mut cx = TaskContext::from_waker(&waker);
    let mut fut = impl_.wait_until_released();
    for _ in 0..100 {
        assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
    }
    assert_eq!(lock(&impl_.release_waiters).len(), 1);
}
