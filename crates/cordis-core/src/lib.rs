#![forbid(unsafe_code)]

//! Native Rust core runtime for Cordis.

macro_rules! impl_default_new {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl Default for $ty {
                fn default() -> Self {
                    Self::new()
                }
            }
        )+
    };
}

#[doc(hidden)]
pub mod chain;
pub mod component;
pub mod context;
pub mod events;
pub mod fiber;
#[cfg(feature = "integrity")]
pub mod integrity;
pub mod service;

pub(crate) mod fast_hash {
    use std::collections::HashMap;
    use std::hash::{BuildHasherDefault, Hasher};

    #[derive(Default)]
    pub(crate) struct FastHasher(u64);

    impl Hasher for FastHasher {
        #[inline]
        fn finish(&self) -> u64 {
            self.0
        }

        #[inline]
        fn write_u64(&mut self, i: u64) {
            self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
        }

        #[inline]
        fn write_u128(&mut self, i: u128) {
            self.write_u64(i as u64);
            self.write_u64((i >> 64) as u64);
        }

        #[inline]
        fn write_usize(&mut self, i: usize) {
            self.write_u64(i as u64);
        }

        #[inline]
        fn write(&mut self, bytes: &[u8]) {
            let (chunks, rem) = bytes.as_chunks::<8>();
            for &c in chunks {
                self.write_u64(u64::from_ne_bytes(c));
            }
            if !rem.is_empty() {
                let mut t = 0u64;
                for (i, &b) in rem.iter().enumerate() {
                    t |= u64::from(b) << (i * 8);
                }
                self.write_u64(t);
            }
        }
    }

    pub(crate) type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
}

pub(crate) async fn catch_async_res<T>(
    name: &str,
    f: impl FnOnce() -> futures_util::future::BoxFuture<'static, Result<T, CoreError>>,
) -> Result<T, CoreError> {
    use futures_util::FutureExt;
    use std::panic::AssertUnwindSafe;

    let fut = std::panic::catch_unwind(AssertUnwindSafe(f))
        .map_err(|p| CoreError::from_panic(p, name))?;
    AssertUnwindSafe(fut)
        .catch_unwind()
        .await
        .unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn sleep_ms(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

#[cfg(target_arch = "wasm32")]
pub async fn sleep_ms(_ms: u64) {}

pub mod lock {
    //! Poison-tolerant standard mutex and rwlock helpers.
    use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

    #[inline]
    pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn into_inner<T>(mutex: Mutex<T>) -> T {
        mutex.into_inner().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
        l.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
        l.write().unwrap_or_else(PoisonError::into_inner)
    }
}

pub mod codec {
    //! Shared `postcard` binary serialization and strict ASCII hex helpers.
    use serde::{Serialize, de::DeserializeOwned};
    use std::fmt;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HexDecodeError {
        InvalidLength { expected: usize, actual: usize },
        OddLength { actual: usize },
        InvalidByte { offset: usize, byte: u8 },
    }

    impl fmt::Display for HexDecodeError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::InvalidLength { expected, actual } => {
                    write!(f, "expected {expected} hex chars, got {actual}")
                }
                Self::OddLength { actual } => {
                    write!(f, "expected even number of hex chars, got {actual}")
                }
                Self::InvalidByte { offset, .. } => {
                    write!(f, "invalid hex byte at offset {offset}")
                }
            }
        }
    }

    impl std::error::Error for HexDecodeError {}

    #[inline]
    pub fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    #[inline]
    pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(value)
    }

    #[inline]
    pub fn decode_postcard_lenient<T: DeserializeOwned>(
        bytes: &[u8],
    ) -> Result<T, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    #[inline]
    pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
        let (v, rem) = postcard::take_from_bytes(bytes)?;
        if rem.is_empty() {
            Ok(v)
        } else {
            Err(postcard::Error::DeserializeBadEncoding)
        }
    }

    #[inline]
    pub fn decode_postcard_with_seed<'de, S: serde::de::DeserializeSeed<'de>>(
        seed: S,
        bytes: &'de [u8],
    ) -> Result<S::Value, postcard::Error> {
        let mut de = postcard::Deserializer::from_bytes(bytes);
        let v = seed.deserialize(&mut de)?;
        if de.finalize()?.is_empty() {
            Ok(v)
        } else {
            Err(postcard::Error::DeserializeBadEncoding)
        }
    }

    pub fn encode_hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), HexDecodeError> {
        for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte {
                offset: i * 2,
                byte: hi_b,
            })?;
            let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte {
                offset: i * 2 + 1,
                byte: lo_b,
            })?;
            out[i] = (hi << 4) | lo;
        }
        Ok(())
    }

    pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
        let b = hex.as_bytes();
        if b.len() != N * 2 {
            return Err(HexDecodeError::InvalidLength {
                expected: N * 2,
                actual: b.len(),
            });
        }
        let mut out = [0u8; N];
        decode_hex_into(b, &mut out)?;
        Ok(out)
    }

    pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
        let b = hex.as_bytes();
        if !b.len().is_multiple_of(2) {
            return Err(HexDecodeError::OddLength { actual: b.len() });
        }
        let mut out = vec![0u8; b.len() / 2];
        decode_hex_into(b, &mut out)?;
        Ok(out)
    }

    pub trait PostcardCodec: Serialize + DeserializeOwned {
        #[inline]
        fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
            encode_postcard(self)
        }

        #[inline]
        fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
            decode_postcard(bytes)
        }
    }

    impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
}

pub mod diagnostics {
    //! Dependency graph snapshots and closest-service name suggestions.
    use crate::{context::RealmId, fiber::FiberState};
    use serde::{Deserialize, Serialize};
    use std::collections::HashSet;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DependencyGraphNode {
        pub fiber_id: u64,
        pub name: String,
        pub state: FiberState,
        pub realms: Vec<RealmId>,
        pub declared_provides: Vec<String>,
        pub live_provides: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DependencyGraphEdge {
        pub from_fiber_id: u64,
        pub to_fiber_id: Option<u64>,
        pub service: String,
        pub realm_id: RealmId,
        pub resolved: bool,
        #[serde(default)]
        pub optional: bool,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DependencyGraphSnapshot {
        pub nodes: Vec<DependencyGraphNode>,
        pub edges: Vec<DependencyGraphEdge>,
    }

    pub fn find_closest_services<I: IntoIterator<Item = S>, S: AsRef<str>>(
        missing: &str,
        candidates: I,
        max_distance: usize,
    ) -> Vec<String> {
        let target: Vec<char> = missing.chars().collect();
        let mut seen = HashSet::new();
        let mut matches = Vec::new();
        for item in candidates {
            let c = item.as_ref();
            if c == missing || max_distance == 0 || !seen.insert(c.to_owned()) {
                continue;
            }
            let b: Vec<char> = c.chars().collect();
            if target.len().abs_diff(b.len()) > max_distance {
                continue;
            }
            let mut prev: Vec<usize> = (0..=b.len()).collect();
            let mut curr = vec![0; b.len() + 1];
            let mut exceeded = false;
            for (i, ca) in target.iter().enumerate() {
                curr[0] = i + 1;
                let mut row_min = curr[0];
                for (j, cb) in b.iter().enumerate() {
                    curr[j + 1] = (prev[j + 1] + 1)
                        .min(curr[j] + 1)
                        .min(prev[j] + usize::from(ca != cb));
                    row_min = row_min.min(curr[j + 1]);
                }
                if row_min > max_distance {
                    exceeded = true;
                    break;
                }
                std::mem::swap(&mut prev, &mut curr);
            }
            if !exceeded && prev[b.len()] <= max_distance {
                matches.push((c.to_owned(), prev[b.len()]));
            }
        }
        matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        matches.into_iter().map(|(n, _)| n).collect()
    }
}

pub mod error {
    //! Core error types for fibers, service access, config validation, and event dispatch.
    use serde::{Deserialize, Serialize};
    use std::fmt;

    macro_rules! impl_msg_error {
        ($($ty:ty),+ $(,)?) => {
            $(
                impl fmt::Display for $ty {
                    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&self.message)
                    }
                }
                impl std::error::Error for $ty {}
            )+
        };
    }

    macro_rules! impl_box_deref {
        ($($ty:ty => $target:ty),+ $(,)?) => {
            $(
                impl std::ops::Deref for $ty {
                    type Target = $target;
                    #[inline]
                    fn deref(&self) -> &$target {
                        &self.0
                    }
                }
            )+
        };
    }

    macro_rules! access_err_ctor {
        ($($f:ident $(($a:ident : $t:ty))? => $k:ident, $fmt:literal);+ $(;)?) => {
            $(
                pub fn $f(service: impl Into<String> $(, $a: $t)?) -> Self {
                    let s = service.into();
                    Self(Box::new(AccessErrorInner {
                        kind: AccessErrorKind::$k,
                        message: format!($fmt, s $(, $a)?),
                        service: s,
                    }))
                }
            )+
        };
    }

    macro_rules! impl_core_from {
        ($($ty:ty => $var:ident),+ $(,)?) => {
            $(
                impl From<$ty> for CoreError {
                    fn from(v: $ty) -> Self {
                        Self::new(CoreErrorKind::$var(v))
                    }
                }
            )+
        };
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    pub enum FiberErrorCode {
        NotRunning,
        Disposed,
        Pending,
        AsyncDisposalRequired,
        StaleContext,
        Timeout,
        CircularDependency,
    }

    impl FiberErrorCode {
        pub fn default_message(self) -> &'static str {
            match self {
                Self::NotRunning => "fiber is not running",
                Self::Disposed => "fiber has been disposed",
                Self::Pending => "fiber is pending",
                Self::AsyncDisposalRequired => {
                    "async disposal required: call dispose().await instead of dispose_sync()"
                }
                Self::StaleContext => "stale context: fiber has moved to a newer generation",
                Self::Timeout => "fiber lifecycle operation timed out",
                Self::CircularDependency => "circular dependency detected",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FiberError {
        pub code: FiberErrorCode,
        pub message: String,
        pub missing: Option<Vec<String>>,
        pub component: Option<String>,
        pub cycle: Option<Vec<String>>,
        #[serde(default)]
        timeout: Option<Box<(String, Option<u64>)>>,
    }

    impl FiberError {
        fn base(code: FiberErrorCode, message: String) -> Self {
            Self {
                code,
                message,
                missing: None,
                component: None,
                cycle: None,
                timeout: None,
            }
        }

        pub fn new(code: FiberErrorCode) -> Self {
            Self::base(code, code.default_message().to_owned())
        }

        pub fn stale_context(expected: u64, actual: u64) -> Self {
            Self::base(
                FiberErrorCode::StaleContext,
                format!(
                    "stale context: fiber is at generation {expected}, but context has generation {actual}"
                ),
            )
        }

        pub fn timeout(phase: &str) -> Self {
            Self {
                timeout: Some(Box::new((phase.to_owned(), None))),
                ..Self::base(FiberErrorCode::Timeout, format!("fiber {phase} timed out"))
            }
        }

        pub fn phase(&self) -> Option<&str> {
            self.timeout.as_ref().map(|t| t.0.as_str())
        }

        pub fn timeout_ms(&self) -> Option<u64> {
            self.timeout.as_ref().and_then(|t| t.1)
        }

        pub fn pending(missing: Vec<String>) -> Self {
            let msg = if missing.is_empty() {
                FiberErrorCode::Pending.default_message().to_owned()
            } else {
                format!(
                    "{}: missing {}",
                    FiberErrorCode::Pending.default_message(),
                    missing.join(", ")
                )
            };
            Self {
                missing: Some(missing),
                ..Self::base(FiberErrorCode::Pending, msg)
            }
        }

        pub fn timeout_with_details(
            component: Option<String>,
            phase: &str,
            timeout_ms: u64,
            missing: Option<Vec<String>>,
        ) -> Self {
            let missing = missing.filter(|d| !d.is_empty());
            let base = match component.as_deref() {
                Some(n) if !n.is_empty() => {
                    format!("fiber <{n}> {phase} timed out after {timeout_ms}ms")
                }
                _ => format!("fiber {phase} timed out after {timeout_ms}ms"),
            };
            let message = missing.as_deref().map_or(base.clone(), |d| {
                format!("{base}: missing {}", d.join(", "))
            });
            Self {
                missing,
                component,
                timeout: Some(Box::new((phase.to_owned(), Some(timeout_ms)))),
                ..Self::base(FiberErrorCode::Timeout, message)
            }
        }

        pub fn circular_dependency(component: Option<String>, cycle: Vec<String>) -> Self {
            let prefix = match component.as_deref() {
                Some(n) if !n.is_empty() => format!("circular dependency detected for fiber <{n}>"),
                _ => FiberErrorCode::CircularDependency
                    .default_message()
                    .to_owned(),
            };
            let message = if cycle.is_empty() {
                prefix
            } else {
                format!("{prefix}: {}", cycle.join(" -> "))
            };
            Self {
                component,
                cycle: Some(cycle),
                ..Self::base(FiberErrorCode::CircularDependency, message)
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ValidationIssue {
        pub message: String,
        pub path: Vec<String>,
    }

    impl ValidationIssue {
        pub fn new(message: impl Into<String>) -> Self {
            Self {
                message: message.into(),
                path: Vec::new(),
            }
        }

        pub fn with_path(message: impl Into<String>, path: Vec<String>) -> Self {
            Self {
                message: message.into(),
                path,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ValidationError {
        pub issues: Vec<ValidationIssue>,
        pub message: String,
    }

    impl ValidationError {
        pub fn new(issues: Vec<ValidationIssue>) -> Self {
            Self::with_prefix(issues, "invalid config")
        }

        pub fn with_prefix(issues: Vec<ValidationIssue>, prefix: &str) -> Self {
            let lines: Vec<String> = issues
                .iter()
                .map(|i| {
                    if i.path.is_empty() {
                        format!("  - {}", i.message)
                    } else {
                        format!("  - {} (at {})", i.message, i.path.join("."))
                    }
                })
                .collect();
            Self {
                message: format!("{prefix}:\n{}", lines.join("\n")),
                issues,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum AccessErrorKind {
        NotInjected,
        InactiveContext,
        NotProvided,
        CannotSetWithoutProvide,
        CannotSetInMultipleFibers,
        CannotSetTransient,
        AlreadyRegistered,
        TypeMismatch,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AccessErrorInner {
        pub kind: AccessErrorKind,
        pub service: String,
        pub message: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct AccessError(Box<AccessErrorInner>);

    impl AccessError {
        #[inline]
        pub fn into_inner(self) -> AccessErrorInner {
            *self.0
        }

        access_err_ctor! {
            not_injected => NotInjected, "cannot get property \"{}\" without inject";
            inactive_context => InactiveContext, "cannot get required service \"{}\" in inactive context";
            not_provided => NotProvided, "service \"{}\" is not provided";
            cannot_set_without_provide => CannotSetWithoutProvide, "cannot set property \"{}\" without provide";
            cannot_set_in_multiple_fibers => CannotSetInMultipleFibers, "cannot set property \"{}\" in multiple fibers";
            cannot_set_transient => CannotSetTransient, "cannot set transient service \"{}\"";
            already_registered(owner: &str) => AlreadyRegistered, "service \"{}\" has been registered at <{}>";
            type_mismatch(expected: &'static str) => TypeMismatch, "service \"{}\" does not match expected type `{}`";
        }
    }

    impl_msg_error!(FiberError, ValidationError, AccessError);
    impl_box_deref!(AccessError => AccessErrorInner, CoreError => CoreErrorKind);

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AggregateError {
        pub event: String,
        pub errors: Vec<String>,
        pub message: String,
    }

    impl AggregateError {
        pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
            let event = event.into();
            Self {
                message: format!("one or more listeners of event \"{event}\" failed"),
                event,
                errors,
            }
        }
    }

    impl fmt::Display for AggregateError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.message)?;
            if !self.errors.is_empty() {
                f.write_str(":")?;
                for err in &self.errors {
                    write!(f, "\n  - {err}")?;
                }
            }
            Ok(())
        }
    }

    impl std::error::Error for AggregateError {}

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum CoreErrorKind {
        Fiber(FiberError),
        Validation(ValidationError),
        Access(AccessError),
        Aggregate(AggregateError),
        Aborted,
        Panic(String),
        Custom(String),
    }

    impl fmt::Display for CoreErrorKind {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Fiber(e) => e.fmt(f),
                Self::Validation(e) => e.fmt(f),
                Self::Access(e) => e.fmt(f),
                Self::Aggregate(e) => e.fmt(f),
                Self::Aborted => f.write_str("operation aborted"),
                Self::Panic(m) | Self::Custom(m) => f.write_str(m),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct CoreError(Box<CoreErrorKind>);

    impl CoreError {
        #[inline]
        pub fn new(kind: CoreErrorKind) -> Self {
            Self(Box::new(kind))
        }

        #[inline]
        pub fn kind(&self) -> &CoreErrorKind {
            &self.0
        }

        #[inline]
        pub fn into_kind(self) -> CoreErrorKind {
            *self.0
        }

        pub fn aborted() -> Self {
            Self::new(CoreErrorKind::Aborted)
        }

        pub fn custom(msg: impl Into<String>) -> Self {
            Self::new(CoreErrorKind::Custom(msg.into()))
        }

        pub fn from_panic(payload: Box<dyn std::any::Any + Send>, ctx: &str) -> Self {
            let d = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_owned());
            Self::new(CoreErrorKind::Panic(format!("{ctx} panicked: {d}")))
        }
    }

    impl From<CoreErrorKind> for CoreError {
        fn from(kind: CoreErrorKind) -> Self {
            Self::new(kind)
        }
    }

    impl From<&str> for CoreError {
        fn from(v: &str) -> Self {
            Self::custom(v)
        }
    }

    impl_core_from!(
        FiberError => Fiber,
        ValidationError => Validation,
        AccessError => Access,
        AggregateError => Aggregate,
        String => Custom
    );

    impl fmt::Display for CoreError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(f)
        }
    }

    impl std::error::Error for CoreError {}
}

pub use codec::{
    HexDecodeError, PostcardCodec, decode_hex_array, decode_hex_bytes, decode_postcard,
    decode_postcard_lenient, decode_postcard_with_seed, encode_hex_lower, encode_postcard,
    hex_nibble,
};
pub use component::{
    Component, ComponentRegistry, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent,
};
pub use context::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
pub use diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
pub use error::{
    AccessError, AccessErrorInner, AccessErrorKind, AggregateError, CoreError, CoreErrorKind,
    FiberError, FiberErrorCode, ValidationError, ValidationIssue,
};
pub use events::{
    AsyncCascadeMode, CascadeMode, EventEmitter, EventKey, EventMode, EventOptions, SyncMode,
};
pub use fiber::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture,
    Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState,
    FiberUpdateEvent, ScheduledFuture,
};
#[cfg(feature = "integrity")]
pub use integrity::*;
pub use service::{
    CallableService, CheckFn, Located, Scoped, Service, ServiceChangePayload, ServiceEvent,
    ServiceImpl, ServiceRegistry, ServiceScope, locate,
};
