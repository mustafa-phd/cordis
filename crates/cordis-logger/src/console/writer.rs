use std::cell::RefCell;
use std::io::Write;

use crate::background::{BackgroundWriter, LogWriteSink, SenderCache, SettlementEvent, WriteOp};
use crate::pool::CachedSender;
use crate::value::LogError;

thread_local! {
    static CONSOLE_SENDER_CACHE: RefCell<Vec<CachedSender<WriteOp<ConsoleStream>>>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy)]
pub enum ConsoleStream {
    Stdout,
    Stderr,
}

pub enum WorkerSink {
    Stdio {
        stdout: std::io::BufWriter<std::io::Stdout>,
        stderr: std::io::BufWriter<std::io::Stderr>,
    },
    Single(std::io::BufWriter<Box<dyn Write + Send>>),
    Split {
        stdout: std::io::BufWriter<Box<dyn Write + Send>>,
        stderr: std::io::BufWriter<Box<dyn Write + Send>>,
    },
}

impl WorkerSink {
    fn is_single(&self) -> bool {
        matches!(self, Self::Single(_))
    }

    fn write_bytes(&mut self, stream: ConsoleStream, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
            Self::Single(writer) => writer.write_all(bytes),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
        }
    }

    fn flush_stream(&mut self, stream: ConsoleStream) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
        }
    }

    fn flush_all(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
        }
    }
}

#[derive(Default)]
pub struct ConsoleBatchState {
    single_dirty: bool,
    stdout_dirty: bool,
    stderr_dirty: bool,
    pending_single_sns: Vec<u64>,
    pending_stdout_sns: Vec<u64>,
    pending_stderr_sns: Vec<u64>,
}

fn settle_flush_result(
    res: std::io::Result<()>,
    pending_sns: &mut Vec<u64>,
    events: &mut Vec<SettlementEvent>,
) {
    match res {
        Ok(()) => {
            for &sn in pending_sns.iter() {
                events.push(SettlementEvent::Resolve(sn));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
            for &sn in pending_sns.iter() {
                events.push(SettlementEvent::Resolve(sn));
            }
        }
        Err(err) => {
            if let Some(&first_sn) = pending_sns.iter().min() {
                events.push(SettlementEvent::Reject(
                    first_sn,
                    LogError::new(err.to_string()),
                ));
            }
        }
    }
    pending_sns.clear();
}

impl LogWriteSink for WorkerSink {
    type Meta = ConsoleStream;
    type BatchState = ConsoleBatchState;

    const THREAD_NAME: &'static str = "cordis-logger-console";
    const SPAWN_PANIC_MSG: &'static str = "failed to spawn cordis-logger console writer thread";
    const QUEUE_FULL_ERR: &'static str =
        "console exporter queue full (backpressure): record dropped";
    const DISCONNECTED_ERR: &'static str =
        "console exporter background writer disconnected: record dropped";

    #[inline]
    fn sender_cache() -> &'static SenderCache<Self::Meta> {
        &CONSOLE_SENDER_CACHE
    }

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        stream: ConsoleStream,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        let is_single = self.is_single();
        match self.write_bytes(stream, bytes) {
            Ok(()) => {
                if is_single {
                    batch.single_dirty = true;
                    if !is_report && sn > 0 {
                        batch.pending_single_sns.push(sn);
                    }
                } else {
                    match stream {
                        ConsoleStream::Stdout => {
                            batch.stdout_dirty = true;
                            if !is_report && sn > 0 {
                                batch.pending_stdout_sns.push(sn);
                            }
                        }
                        ConsoleStream::Stderr => {
                            batch.stderr_dirty = true;
                            if !is_report && sn > 0 {
                                batch.pending_stderr_sns.push(sn);
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if !is_report && sn > 0 {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) => {
                if !is_report && sn > 0 {
                    events.push(SettlementEvent::Reject(sn, LogError::new(err.to_string())));
                }
            }
        }
    }

    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        if self.is_single() {
            if batch.single_dirty || force_flush {
                let res = self.flush_all();
                batch.single_dirty = false;
                settle_flush_result(res, &mut batch.pending_single_sns, events);
            }
        } else {
            if batch.stdout_dirty || force_flush {
                let res = self.flush_stream(ConsoleStream::Stdout);
                batch.stdout_dirty = false;
                settle_flush_result(res, &mut batch.pending_stdout_sns, events);
            }
            if batch.stderr_dirty || force_flush {
                let res = self.flush_stream(ConsoleStream::Stderr);
                batch.stderr_dirty = false;
                settle_flush_result(res, &mut batch.pending_stderr_sns, events);
            }
        }
    }

    fn final_flush(&mut self) {
        let _ = self.flush_all();
    }
}

pub type BackgroundConsoleWriter = BackgroundWriter<WorkerSink>;
