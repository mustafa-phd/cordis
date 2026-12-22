use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, Context, Scoped};

use crate::TimerService;

pub(crate) type DisposeCallback = Box<dyn FnOnce() + Send>;

struct PairSubscriptions {
    aborted: bool,
    primary: Option<AbortSubscription>,
    secondary: Option<AbortSubscription>,
}

enum SubscriptionInner {
    Single(#[allow(dead_code)] AbortSubscription),
    Pair(Arc<Mutex<PairSubscriptions>>),
}

/// RAII abort subscription handle for a single timer bound to one or two [`AbortSignal`]s.
///
/// Dropping [`TimerSubscription`] unregisters all associated abort listeners in O(1) time.
pub struct TimerSubscription {
    inner: SubscriptionInner,
}

impl Drop for TimerSubscription {
    fn drop(&mut self) {
        if let SubscriptionInner::Pair(subs) = &self.inner {
            let (primary, secondary) = {
                let mut guard = lock(subs);
                (guard.primary.take(), guard.secondary.take())
            };
            // Drop subscriptions outside the mutex to avoid re-entrant deadlocks.
            drop(primary);
            drop(secondary);
        }
    }
}

/// Lightweight fiber-scoped cancellation handle backed directly by [`cordis_core::AbortSignal`].
///
/// Supports either a single fiber signal (`for_context`) or a caller + provider pair
/// (`from_scoped`), automatically deduplicating when both refer to the same fiber execution.
#[derive(Clone)]
pub(crate) struct TimerScope {
    primary: AbortSignal,
    secondary: Option<AbortSignal>,
}

impl TimerScope {
    pub(crate) fn from_context(ctx: &Context) -> Self {
        Self {
            primary: ctx.fiber().signal(),
            secondary: None,
        }
    }

    pub(crate) fn from_scoped(scoped: &Scoped<TimerService>) -> Self {
        let primary = scoped.use_site().fiber().signal();
        let def_signal = scoped.def_site().fiber().signal();
        let secondary = if primary.ptr_eq(&def_signal) {
            None
        } else {
            Some(def_signal)
        };
        Self { primary, secondary }
    }

    #[inline]
    pub(crate) fn is_disposed(&self) -> bool {
        self.primary.is_aborted() || self.secondary.as_ref().is_some_and(AbortSignal::is_aborted)
    }

    /// Registers a one-shot cleanup callback on the underlying fiber abort signal(s).
    ///
    /// If any bound signal is already aborted, runs `callback` immediately and returns `None`.
    /// Otherwise returns a [`TimerSubscription`] whose drop unregisters all listeners in O(1) time.
    /// In dual-signal mode, aborting either signal runs `callback` once and immediately unregisters
    /// the sibling signal's listener so long-lived provider fibers do not accumulate dead listeners.
    pub(crate) fn on_abort<F>(&self, callback: F) -> Option<TimerSubscription>
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_disposed() {
            callback();
            return None;
        }

        let Some(ref secondary) = self.secondary else {
            let sub = self.primary.on_abort_scoped(callback);
            if self.primary.is_aborted() {
                drop(sub);
                return None;
            }
            return Some(TimerSubscription {
                inner: SubscriptionInner::Single(sub),
            });
        };

        let cb: Arc<Mutex<Option<DisposeCallback>>> =
            Arc::new(Mutex::new(Some(Box::new(callback))));
        let subs = Arc::new(Mutex::new(PairSubscriptions {
            aborted: false,
            primary: None,
            secondary: None,
        }));

        let cb1 = Arc::clone(&cb);
        let subs1 = Arc::clone(&subs);
        let sub1 = self.primary.on_abort_scoped(move || {
            let (p, s) = {
                let mut guard = lock(&subs1);
                guard.aborted = true;
                (guard.primary.take(), guard.secondary.take())
            };
            drop(p);
            drop(s);
            if let Some(f) = lock(&cb1).take() {
                f();
            }
        });

        let already_aborted = {
            let mut guard = lock(&subs);
            if guard.aborted {
                true
            } else {
                guard.primary = Some(sub1);
                false
            }
        };
        if already_aborted {
            return None;
        }

        let cb2 = Arc::clone(&cb);
        let subs2 = Arc::clone(&subs);
        let sub2 = secondary.on_abort_scoped(move || {
            let (p, s) = {
                let mut guard = lock(&subs2);
                guard.aborted = true;
                (guard.primary.take(), guard.secondary.take())
            };
            drop(p);
            drop(s);
            if let Some(f) = lock(&cb2).take() {
                f();
            }
        });

        let to_drop = {
            let mut guard = lock(&subs);
            if guard.aborted {
                Some(sub2)
            } else {
                guard.secondary = Some(sub2);
                None
            }
        };
        if let Some(sub2) = to_drop {
            drop(sub2);
            return None;
        }

        Some(TimerSubscription {
            inner: SubscriptionInner::Pair(subs),
        })
    }
}
