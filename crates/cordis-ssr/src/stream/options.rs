//! Rendering options and timeout defaults for SSR streaming and buffered rendering.

use std::time::Duration;

#[cfg(doc)]
use crate::html::FALLBACK;

/// Default per-boundary timeout for deferred `Suspense` futures (15 seconds).
pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);

/// Default overall render/stream timeout budget (30 seconds).
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls how failed or timed-out deferred `Suspense` futures are handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
    /// Replace failed boundaries with their error fallback (or [`FALLBACK`]) so
    /// the rest of the page streams intact.
    #[default]
    Fallback,
    /// Propagate the first deferred error and fail rendering/streaming.
    Strict,
}

/// Rendering configuration including optional CSP `nonce`, error-boundary mode,
/// and bounded per-boundary / overall render timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOptions {
    /// Optional Content-Security-Policy nonce added as `nonce="..."` to emitted
    /// swap `<script>` tags.
    pub nonce: Option<String>,
    /// Behavior when a deferred `Suspense` future returns `Err` or times out.
    pub error_mode: ErrorMode,
    /// Maximum time to wait for any single `Suspense` boundary. `None` disables
    /// the per-boundary timeout.
    pub boundary_timeout: Option<Duration>,
    /// Maximum total time budget for the entire render or stream. `None` disables
    /// the overall render timeout.
    pub render_timeout: Option<Duration>,
}

impl Default for RenderOptions {
    #[inline]
    fn default() -> Self {
        Self {
            nonce: None,
            error_mode: ErrorMode::Fallback,
            boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
            render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
        }
    }
}

impl RenderOptions {
    /// Creates default options (`nonce: None`, `error_mode: ErrorMode::Fallback`,
    /// `boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT)`,
    /// `render_timeout: Some(DEFAULT_RENDER_TIMEOUT)`).
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CSP `nonce` attribute for emitted swap `<script>` tags.
    #[inline]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Sets the error handling mode for failed deferred `Suspense` futures.
    #[inline]
    pub fn with_error_mode(mut self, error_mode: ErrorMode) -> Self {
        self.error_mode = error_mode;
        self
    }

    /// Sets the per-boundary timeout for deferred `Suspense` futures (`None` disables).
    #[inline]
    pub fn with_boundary_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.boundary_timeout = timeout;
        self
    }

    /// Sets the overall render/stream timeout budget (`None` disables).
    #[inline]
    pub fn with_render_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.render_timeout = timeout;
        self
    }
}
