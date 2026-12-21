use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use cordis_logger::{ExportOutcome, Exporter, ExporterConfig, LogError, LogValue, Message};

pub(crate) struct CaptureExporter {
    config: ExporterConfig,
    messages: Arc<Mutex<Vec<Message>>>,
}

impl CaptureExporter {
    pub(crate) fn new(level: u8) -> (Arc<Self>, Arc<Mutex<Vec<Message>>>) {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let exp = Arc::new(Self {
            config: ExporterConfig::new()
                .with_colors(Some(0))
                .with_default_level(level),
            messages: Arc::clone(&messages),
        });
        (exp, messages)
    }
}

impl Exporter for CaptureExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok(self.config.clone())
    }
    fn export(&self, message: &Message) -> ExportOutcome {
        self.messages.lock().unwrap().push(message.clone());
        ExportOutcome::Delivered
    }
}

pub(crate) fn json_to_log_value(v: &serde_json::Value) -> LogValue {
    match v {
        serde_json::Value::Null => LogValue::Null,
        serde_json::Value::Bool(b) => LogValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                LogValue::Int(i)
            } else {
                LogValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => LogValue::String(s.clone()),
        serde_json::Value::Array(arr) => {
            LogValue::Array(arr.iter().map(json_to_log_value).collect())
        }
        serde_json::Value::Object(map) => LogValue::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), json_to_log_value(val)))
                .collect(),
        ),
    }
}

#[derive(Clone, Default)]
pub(crate) struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    pub(crate) fn take_string(&self) -> String {
        let mut guard = self.0.lock().unwrap();
        let out = String::from_utf8(guard.clone()).unwrap();
        guard.clear();
        out
    }

    pub(crate) fn take_bytes(&self) -> Vec<u8> {
        let mut guard = self.0.lock().unwrap();
        std::mem::take(&mut *guard)
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
