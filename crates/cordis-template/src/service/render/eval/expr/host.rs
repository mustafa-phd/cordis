use super::{
  super::{EvalEnv, VmBudget},
  val::vm_err,
};
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use cordis_ssr::TemplateValue;
use std::{collections::BTreeMap, sync::Arc};

fn map_postcard_alloc_err(
  e: &cordis_integrity::codec::PostcardDecodeError, budget: &mut VmBudget, alloc_exceeded: bool, sp: SourceSpan, fallback: impl FnOnce(String) -> TemplateError,
) -> TemplateError {
  if matches!(e, cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. }) && alloc_exceeded {
    let _ = budget.alloc_exceeded(sp);
    vm_err(VmErrorKind::AllocationLimitExceeded { limit: budget.limits.max_allocations }, sp)
  } else {
    fallback(e.to_string())
  }
}

type PostcardFn = dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync;

pub(super) fn call_postcard_host(func: &PostcardFn, args: &[TemplateValue], max_payload_bytes: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, with_encoded_postcard_bounded};
  let req_limit = max_payload_bytes.min(budget.alloc_remaining);
  let resp = with_encoded_postcard_bounded(args, req_limit, |encoded| {
    budget.charge_alloc(encoded.len(), sp)?;
    func(encoded).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))
  })
  .map_err(|e| map_postcard_alloc_err(&e, budget, budget.alloc_remaining < max_payload_bytes, sp, |m| vm_err(VmErrorKind::HostCallFailed(m), sp)))??;
  let resp_limit = max_payload_bytes.min(budget.alloc_remaining);
  if resp.len() > resp_limit {
    let err = PostcardDecodeError::PayloadTooLarge { actual: resp.len(), max: max_payload_bytes };
    return Err(map_postcard_alloc_err(&err, budget, budget.alloc_remaining < max_payload_bytes, sp, |m| vm_err(VmErrorKind::HostCallFailed(m), sp)));
  }
  let max_depth = budget.limits.max_depth.saturating_sub(budget.depth).min(DEFAULT_MAX_POSTCARD_DEPTH);
  decode_postcard_with_limits::<TemplateValue>(&resp, resp_limit, max_depth).map_err(|e| match e {
    PostcardDecodeError::DepthExceeded { .. } => vm_err(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp),
    other => vm_err(VmErrorKind::HostCallFailed(other.to_string()), sp),
  })
}

pub(in super::super) fn encode_slot_props(env: &EvalEnv<'_, '_>, budget: &mut VmBudget) -> Result<Arc<[u8]>, TemplateError> {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, PostcardDecodeError, with_encoded_postcard_bounded};
  let (sp, mut props, mut err) = (SourceSpan::default(), BTreeMap::new(), None);
  env.props.for_each_merged(env.prop_schema, |k, v| {
    if let Err(e) = budget.charge_fuel(1, sp).and_then(|()| budget.charge_alloc(size_of::<(&str, &TemplateValue)>(), sp)) {
      err = Some(e);
      return true;
    }
    props.insert(k, v);
    false
  });
  if let Some(e) = err {
    return Err(e);
  }
  if props.is_empty() {
    return Ok(Arc::from([]));
  }
  let max_bytes = DEFAULT_MAX_POSTCARD_BYTES.min(budget.alloc_remaining);
  with_encoded_postcard_bounded(&props, max_bytes, |bytes| {
    budget.charge_alloc(bytes.len(), sp)?;
    Ok::<Arc<[u8]>, TemplateError>(Arc::from(bytes))
  })
  .map_err(|e| {
    let over = matches!(e, PostcardDecodeError::PayloadTooLarge { actual, .. } if actual > budget.alloc_remaining);
    map_postcard_alloc_err(&e, budget, over, sp, TemplateError::Codec)
  })?
}
