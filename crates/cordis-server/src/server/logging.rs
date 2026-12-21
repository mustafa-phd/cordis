use std::sync::Arc;
use std::time::Duration;

/// Structured metadata emitted upon HTTP request completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLogEntry {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
}

/// Structured metadata emitted on 5xx and unexpected server errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorLogEntry {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub message: String,
}

type RequestLogFn = Arc<dyn Fn(&RequestLogEntry) + Send + Sync + 'static>;
type ErrorLogFn = Arc<dyn Fn(&ErrorLogEntry) + Send + Sync + 'static>;

/// Optional logger service registered under `"std:logger"` for observing server requests and errors.
#[derive(Clone)]
pub struct ServerLogger {
    on_error: Arc<dyn Fn(&str) + Send + Sync + 'static>,
    on_request: Option<RequestLogFn>,
    on_structured_error: Option<ErrorLogFn>,
}

impl ServerLogger {
    /// Creates a new [`ServerLogger`] invoking `on_error` for 5xx and unexpected errors.
    pub fn new<F>(on_error: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            on_error: Arc::new(on_error),
            on_request: None,
            on_structured_error: None,
        }
    }

    /// Attaches a structured request completion callback receiving `req_id`, `method`, `path`,
    /// `status`, and elapsed `latency`.
    pub fn with_request_logger<F>(mut self, on_request: F) -> Self
    where
        F: Fn(&RequestLogEntry) + Send + Sync + 'static,
    {
        self.on_request = Some(Arc::new(on_request));
        self
    }

    /// Attaches a structured error callback receiving `req_id`, `method`, `path`, `status`,
    /// and `message` on 5xx and unexpected errors.
    pub fn with_error_logger<F>(mut self, on_structured_error: F) -> Self
    where
        F: Fn(&ErrorLogEntry) + Send + Sync + 'static,
    {
        self.on_structured_error = Some(Arc::new(on_structured_error));
        self
    }

    /// Returns `true` if a structured request completion callback is attached.
    pub fn has_request_logger(&self) -> bool {
        self.on_request.is_some()
    }

    /// Emits a plain error log entry.
    pub fn error(&self, message: &str) {
        (self.on_error)(message);
    }

    /// Emits a structured request completion log entry with elapsed latency.
    pub fn log_request(&self, entry: &RequestLogEntry) {
        if let Some(ref cb) = self.on_request {
            cb(entry);
        }
    }

    /// Emits a structured error log entry and forwards a formatted summary to `on_error`.
    pub fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(ref cb) = self.on_structured_error {
            cb(entry);
        }
        let formatted = format!(
            "[req_id={}] {} {} ({}): {}",
            entry.req_id, entry.method, entry.path, entry.status, entry.message
        );
        (self.on_error)(&formatted);
    }
}
