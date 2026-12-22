use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use crate::exporter::{ExportOutcome, ExporterConfig};
use crate::level::{LoggerLevel, resolve_levels_map};
use crate::lock::{lock, read};
use crate::redact::{ActiveNodes, redact_map_cow, redact_message_compiled, redact_value_cow};
use crate::value::{LogError, LogValue, LoggerType, Message, TraceContext, current_trace_context};

use super::{LoggerService, RegisteredExporter, RingBuffer};

impl LoggerService {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        is_report: bool,
        name: &Arc<str>,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &Arc<BTreeMap<String, LogValue>>,
        explicit_trace: Option<TraceContext>,
        ts_override: Option<u64>,
    ) {
        if !self.is_level_enabled(level, logger_level) {
            return;
        }

        // Snapshot immutable exporter list, pre-compiled service redaction config, and
        // cached env level filter under a shared read lock so exporters execute without
        // holding the registry lock.
        let (exporters, service_redact, env_filter) = {
            let guard = read(&self.state.registry);
            (
                Arc::clone(&guard.exporters),
                guard.redact.clone(),
                guard.env_filter.clone(),
            )
        };
        if exporters.is_empty() {
            return;
        }

        enum LazyMessage {
            Empty,
            Owned(Message),
            Shared(Arc<Message>),
        }
        impl LazyMessage {
            #[inline]
            fn as_message(&self) -> &Message {
                match self {
                    Self::Owned(m) => m,
                    Self::Shared(m) => m,
                    Self::Empty => unreachable!(),
                }
            }
            #[inline]
            fn as_shared(&mut self) -> Arc<Message> {
                match self {
                    Self::Shared(m) => Arc::clone(m),
                    Self::Owned(_) => {
                        let Self::Owned(msg) = std::mem::replace(self, Self::Empty) else {
                            unreachable!();
                        };
                        let shared = Arc::new(msg);
                        *self = Self::Shared(Arc::clone(&shared));
                        shared
                    }
                    Self::Empty => unreachable!(),
                }
            }
        }

        let mut sn: Option<u64> = None;
        let mut ts: Option<u64> = None;
        let mut sample_now_ms: Option<u64> = None;
        let mut errors: Vec<LogError> = Vec::new();
        let mut raw_args = Some(args);
        let mut base_message: Option<LazyMessage> = None;

        let alloc_sn_ts = |sn: &mut Option<u64>, ts: &mut Option<u64>, cached_now: Option<u64>| {
            if sn.is_none() {
                let next_sn = self.state.sn_message.fetch_add(1, Ordering::AcqRel) + 1;
                *sn = Some(next_sn);
                *ts = Some(
                    ts_override
                        .or(cached_now)
                        .unwrap_or_else(|| (self.state.clock)()),
                );
            }
        };

        for entry in exporters.iter() {
            let dynamic_cfg;
            let cfg: &ExporterConfig = match &entry.static_config {
                Some(static_cfg) => static_cfg.as_ref(),
                None => match entry.exporter.shared_config() {
                    Ok(c) => {
                        dynamic_cfg = c;
                        dynamic_cfg.as_ref()
                    }
                    Err(err) => {
                        alloc_sn_ts(&mut sn, &mut ts, sample_now_ms);
                        let cur_sn = sn.unwrap();
                        if !is_report && reject_entry(entry, cur_sn) {
                            errors.push(err);
                        }
                        continue;
                    }
                },
            };

            let target_level = cfg
                .meta
                .levels
                .as_ref()
                .and_then(|map| resolve_levels_map(map, name))
                .or(logger_level)
                .or_else(|| env_filter.as_deref().and_then(|f| f.resolve(name)))
                .unwrap_or(LoggerLevel::Info.as_u8());

            let off = LoggerLevel::Off.as_u8();
            if level == off || target_level == off || target_level < level {
                continue;
            }

            if !is_report
                && let Some(policy) = cfg.meta.sampling
                && policy.tick_ms > 0
                && policy.min_level.is_none_or(|min| level >= min)
            {
                let now_ms = *sample_now_ms.get_or_insert_with(|| {
                    ts_override.or(ts).unwrap_or_else(|| (self.state.clock)())
                });
                if let Some(sampler) = &entry.sampler
                    && !sampler.allow(name, level, now_ms, policy)
                {
                    entry.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            alloc_sn_ts(&mut sn, &mut ts, sample_now_ms);
            let cur_sn = sn.unwrap();

            let base_msg = base_message.get_or_insert_with(|| {
                let owned_args = raw_args.take().unwrap_or_default();
                let (final_args, final_bindings) = match &service_redact {
                    Some(compiled) => {
                        let root = ActiveNodes::single(compiled.root());
                        let censor = &compiled.source.censor;
                        let remove = compiled.source.remove;
                        let mut ancestors = Vec::new();
                        let redacted_args = owned_args
                            .into_iter()
                            .map(|arg| {
                                ancestors.clear();
                                match redact_value_cow(
                                    &arg,
                                    &root,
                                    censor,
                                    remove,
                                    0,
                                    &mut ancestors,
                                ) {
                                    Cow::Borrowed(_) => arg,
                                    Cow::Owned(redacted) => redacted,
                                }
                            })
                            .collect();
                        ancestors.clear();
                        let redacted_bindings = match redact_map_cow(
                            bindings,
                            &root,
                            censor,
                            remove,
                            0,
                            &mut ancestors,
                        ) {
                            Cow::Borrowed(_) => Arc::clone(bindings),
                            Cow::Owned(redacted) => Arc::new(redacted),
                        };
                        (redacted_args, redacted_bindings)
                    }
                    None => (owned_args, Arc::clone(bindings)),
                };
                let active_trace = explicit_trace.or_else(current_trace_context);
                let (trace_id, span_id, trace_flags) = match active_trace {
                    Some(ctx) => (
                        Some(ctx.trace_id_hex()),
                        Some(ctx.span_id_hex()),
                        Some(ctx.trace_flags),
                    ),
                    None => (None, None, None),
                };
                LazyMessage::Owned(Message {
                    sn: cur_sn,
                    ts: ts.unwrap(),
                    name: Arc::clone(name),
                    kind,
                    level,
                    args: final_args,
                    fiber: fiber.map(ToString::to_string),
                    bindings: final_bindings,
                    trace_id,
                    span_id,
                    trace_flags,
                })
            });

            if entry.is_buffer {
                push_ring_buffer(&self.state.buffer, base_msg.as_shared());
                if !is_report {
                    entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                }
                continue;
            }

            let msg_ref = base_msg.as_message();
            let outcome = if let Some(compiled) = &entry.static_redact {
                let redacted = redact_message_compiled(msg_ref, compiled);
                entry
                    .exporter
                    .export_pre_redacted_with_context(redacted.as_ref(), is_report)
            } else if entry.static_config.is_some() {
                entry
                    .exporter
                    .export_pre_redacted_with_context(msg_ref, is_report)
            } else if let Some(compiled) = cfg.resolve_compiled_redact() {
                let redacted = redact_message_compiled(msg_ref, &compiled);
                entry
                    .exporter
                    .export_pre_redacted_with_context(redacted.as_ref(), is_report)
            } else {
                entry
                    .exporter
                    .export_pre_redacted_with_context(msg_ref, is_report)
            };

            match outcome {
                ExportOutcome::Delivered => {
                    if !is_report {
                        entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                    }
                }
                ExportOutcome::Pending => {}
                ExportOutcome::Failed(err) => {
                    if !is_report && reject_entry(entry, cur_sn) {
                        errors.push(err);
                    }
                }
            }
        }

        for err in errors {
            self.report_error(&err);
        }
    }
}

pub(super) fn push_ring_buffer(buffer: &Mutex<RingBuffer>, message: Arc<Message>) {
    let mut guard = lock(buffer);
    let limit = guard.limit;
    guard.messages.push_back(message);
    while guard.messages.len() > limit {
        guard.messages.pop_front();
    }
}

pub(super) fn reject_entry(entry: &RegisteredExporter, sn: u64) -> bool {
    let mut reported_guard = lock(&entry.reported);
    let success = entry.success.load(Ordering::Acquire);
    if let Some(reported) = *reported_guard
        && !(reported < success && success < sn)
    {
        return false;
    }
    *reported_guard = Some(sn);
    true
}
