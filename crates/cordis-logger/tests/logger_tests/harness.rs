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

pub(crate) fn json_to_log_value(v: &sonic_rs::Value) -> LogValue {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    if v.is_null() {
        LogValue::Null
    } else if let Some(b) = v.as_bool() {
        LogValue::Bool(b)
    } else if let Some(i) = v.as_i64() {
        LogValue::Int(i)
    } else if let Some(f) = v.as_f64() {
        LogValue::Float(f)
    } else if let Some(s) = v.as_str() {
        LogValue::String(s.to_owned())
    } else if let Some(arr) = v.as_array() {
        LogValue::Array(arr.iter().map(json_to_log_value).collect())
    } else if let Some(map) = v.as_object() {
        LogValue::Object(
            map.iter()
                .map(|(k, val)| (k.to_owned(), json_to_log_value(val)))
                .collect(),
        )
    } else {
        LogValue::Null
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
