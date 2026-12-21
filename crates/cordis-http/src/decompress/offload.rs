use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::body::BoxByteStream;
use crate::error::HttpError;

use super::pipeline::{DecompressPipeline, PipelineStep};

/// Bounded compressed-input channel capacity providing backpressure from the blocking
/// decompression worker back to the upstream network stream.
const OFFLOAD_INPUT_CHANNEL_CAPACITY: usize = 4;

/// Bounded decompressed-output channel capacity providing backpressure from the consumer
/// back to the blocking decompression worker.
const OFFLOAD_OUTPUT_CHANNEL_CAPACITY: usize = 8;

enum WorkerInput {
    Chunk(Bytes),
    UpstreamErr(HttpError),
    Eof,
}

/// Offloaded decompression handle running `DecompressPipeline` on Tokio's blocking pool
/// with bounded channel backpressure and prompt cancellation on drop or error.
pub(super) struct OffloadedDecompressor {
    out_rx: mpsc::Receiver<Result<Bytes, HttpError>>,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    feeder_handle: Option<JoinHandle<()>>,
    _worker_handle: JoinHandle<()>,
}

impl OffloadedDecompressor {
    pub(super) fn spawn(
        handle: &Handle,
        pipeline: DecompressPipeline,
        upstream: Option<BoxByteStream>,
        upstream_eof: bool,
    ) -> Self {
        let (out_tx, out_rx) = mpsc::channel(OFFLOAD_OUTPUT_CHANNEL_CAPACITY);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());

        let (in_rx, feeder_handle) = if !upstream_eof && let Some(mut upstream_stream) = upstream {
            let (in_tx, in_rx) = mpsc::channel::<WorkerInput>(OFFLOAD_INPUT_CHANNEL_CAPACITY);
            let feeder_cancel = Arc::clone(&cancel);
            let feeder_notify = Arc::clone(&cancel_notify);
            let feeder = handle.spawn(async move {
                loop {
                    if feeder_cancel.load(Ordering::Acquire) {
                        break;
                    }
                    let permit = tokio::select! {
                        biased;
                        _ = feeder_notify.notified() => break,
                        res = in_tx.reserve() => match res {
                            Ok(permit) => permit,
                            Err(_) => break,
                        },
                    };
                    let item = tokio::select! {
                        biased;
                        _ = feeder_notify.notified() => break,
                        next = upstream_stream.next() => next,
                    };
                    match item {
                        Some(Ok(chunk)) => {
                            if !chunk.is_empty() {
                                permit.send(WorkerInput::Chunk(chunk));
                            }
                        }
                        Some(Err(err)) => {
                            permit.send(WorkerInput::UpstreamErr(err));
                            break;
                        }
                        None => {
                            permit.send(WorkerInput::Eof);
                            break;
                        }
                    }
                }
            });
            (Some(in_rx), Some(feeder))
        } else {
            (None, None)
        };

        let worker_cancel = Arc::clone(&cancel);
        let worker_notify = Arc::clone(&cancel_notify);
        let worker_handle = handle.spawn_blocking(move || {
            run_blocking_worker(
                pipeline,
                in_rx,
                upstream_eof,
                out_tx,
                worker_cancel,
                worker_notify,
            );
        });

        Self {
            out_rx,
            cancel,
            cancel_notify,
            feeder_handle,
            _worker_handle: worker_handle,
        }
    }

    pub(super) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, HttpError>>> {
        self.out_rx.poll_recv(cx)
    }
}

impl Drop for OffloadedDecompressor {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
        self.out_rx.close();
        if let Some(feeder) = self.feeder_handle.take() {
            feeder.abort();
        }
    }
}

fn run_blocking_worker(
    mut pipeline: DecompressPipeline,
    mut in_rx: Option<mpsc::Receiver<WorkerInput>>,
    mut upstream_eof: bool,
    out_tx: mpsc::Sender<Result<Bytes, HttpError>>,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) {
    let signal_cancel = || {
        cancel.store(true, Ordering::Release);
        cancel_notify.notify_waiters();
    };

    loop {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        match pipeline.step() {
            PipelineStep::Output(chunk) => {
                if out_tx.blocking_send(Ok(chunk)).is_err() {
                    signal_cancel();
                    break;
                }
            }
            PipelineStep::Eof => {
                signal_cancel();
                break;
            }
            PipelineStep::Error(err) => {
                let _ = out_tx.blocking_send(Err(err));
                signal_cancel();
                break;
            }
            PipelineStep::NeedsInput => {
                if upstream_eof {
                    break;
                }
                let Some(rx) = in_rx.as_mut() else {
                    break;
                };
                match rx.blocking_recv() {
                    Some(WorkerInput::Chunk(chunk)) => {
                        pipeline.push_input(chunk);
                    }
                    Some(WorkerInput::UpstreamErr(err)) => {
                        let _ = out_tx.blocking_send(Err(err));
                        signal_cancel();
                        break;
                    }
                    Some(WorkerInput::Eof) => {
                        upstream_eof = true;
                        if pipeline.total_in() == 0 {
                            break;
                        }
                        pipeline.set_eof();
                    }
                    None => {
                        break;
                    }
                }
            }
        }
    }
}
