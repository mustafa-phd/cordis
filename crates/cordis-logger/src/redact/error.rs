use std::borrow::Cow;

use crate::value::{LogError, LogValue};

use super::config::DEFAULT_REDACT_MAX_DEPTH;
use super::engine::redact_map_cow;
use super::trie::{ActiveNodes, StepResult, format_usize_stack, step_active};

pub(crate) fn redact_error_cow<'a>(
    err: &'a LogError,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    if active.is_empty()
        || (err.properties.is_empty()
            && err.cause.is_none()
            && err.errors.is_none()
            && err.suppressed.is_none())
    {
        return Cow::Borrowed(err);
    }

    let pushed_id = if let Some(id) = err.id {
        error_ancestors.push(id);
        true
    } else {
        false
    };

    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        match step_active(active, Some("cause")) {
            StepResult::Matched => {
                changed = true;
                new_cause = Some(None);
                if !remove {
                    extra_props.push(("cause".to_string(), LogValue::String(censor.to_string())));
                }
            }
            StepResult::Continue(next) => {
                if cause.id.is_some_and(|id| error_ancestors.contains(&id)) {
                    changed = true;
                    new_cause = Some(None);
                    extra_props.push(("cause".to_string(), LogValue::Circular));
                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                    changed = true;
                    new_cause = Some(None);
                    extra_props.push((
                        "cause".to_string(),
                        LogValue::String("[Object]".to_string()),
                    ));
                } else if let Cow::Owned(redacted_cause) =
                    redact_error_cow(cause, &next, censor, remove, depth + 1, error_ancestors)
                {
                    changed = true;
                    new_cause = Some(Some(Box::new(redacted_cause)));
                }
            }
            StepResult::NoMatch => {}
        }
    }

    if let Some(members) = &err.errors {
        match step_active(active, Some("errors")) {
            StepResult::Matched => {
                changed = true;
                new_errors = Some(None);
                if !remove {
                    extra_props.push(("errors".to_string(), LogValue::String(censor.to_string())));
                }
            }
            StepResult::Continue(next) if !members.is_empty() && next.can_match_array() => {
                let mut out_members: Option<Vec<LogError>> = None;
                let mut fallback_values: Option<Vec<LogValue>> = None;
                fn promote_fallback<'v>(
                    fallback_values: &'v mut Option<Vec<LogValue>>,
                    out_members: &mut Option<Vec<LogError>>,
                    members: &[LogError],
                    idx: usize,
                ) -> &'v mut Vec<LogValue> {
                    fallback_values.get_or_insert_with(|| match out_members.take() {
                        Some(prev) => prev.into_iter().map(LogValue::Error).collect(),
                        None => members[..idx]
                            .iter()
                            .cloned()
                            .map(LogValue::Error)
                            .collect(),
                    })
                }
                if next.needs_index_key() {
                    let mut key_buf = [0u8; 20];
                    for (idx, member) in members.iter().enumerate() {
                        let key = format_usize_stack(idx, &mut key_buf);
                        match step_active(&next, Some(key)) {
                            StepResult::Matched => {
                                let vals = promote_fallback(
                                    &mut fallback_values,
                                    &mut out_members,
                                    members,
                                    idx,
                                );
                                if !remove {
                                    vals.push(LogValue::String(censor.to_string()));
                                }
                            }
                            StepResult::Continue(sub_next) => {
                                if member.id.is_some_and(|id| error_ancestors.contains(&id)) {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::Circular);
                                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::String("[Object]".to_string()));
                                } else {
                                    match redact_error_cow(
                                        member,
                                        &sub_next,
                                        censor,
                                        remove,
                                        depth + 1,
                                        error_ancestors,
                                    ) {
                                        Cow::Borrowed(_) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(member.clone()));
                                            } else if let Some(vec) = out_members.as_mut() {
                                                vec.push(member.clone());
                                            }
                                        }
                                        Cow::Owned(redacted_member) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(redacted_member));
                                            } else {
                                                let vec = out_members
                                                    .get_or_insert_with(|| members[..idx].to_vec());
                                                vec.push(redacted_member);
                                            }
                                        }
                                    }
                                }
                            }
                            StepResult::NoMatch => {
                                if let Some(vals) = fallback_values.as_mut() {
                                    vals.push(LogValue::Error(member.clone()));
                                } else if let Some(vec) = out_members.as_mut() {
                                    vec.push(member.clone());
                                }
                            }
                        }
                    }
                } else {
                    match step_active(&next, None) {
                        StepResult::Matched => {
                            let vals = if remove {
                                Vec::new()
                            } else {
                                vec![LogValue::String(censor.to_string()); members.len()]
                            };
                            fallback_values = Some(vals);
                        }
                        StepResult::Continue(sub_next) => {
                            for (idx, member) in members.iter().enumerate() {
                                if member.id.is_some_and(|id| error_ancestors.contains(&id)) {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::Circular);
                                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::String("[Object]".to_string()));
                                } else {
                                    match redact_error_cow(
                                        member,
                                        &sub_next,
                                        censor,
                                        remove,
                                        depth + 1,
                                        error_ancestors,
                                    ) {
                                        Cow::Borrowed(_) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(member.clone()));
                                            } else if let Some(vec) = out_members.as_mut() {
                                                vec.push(member.clone());
                                            }
                                        }
                                        Cow::Owned(redacted_member) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(redacted_member));
                                            } else {
                                                let vec = out_members
                                                    .get_or_insert_with(|| members[..idx].to_vec());
                                                vec.push(redacted_member);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        StepResult::NoMatch => {}
                    }
                }
                if let Some(vals) = fallback_values {
                    changed = true;
                    new_errors = Some(None);
                    extra_props.push(("errors".to_string(), LogValue::Array(vals)));
                } else if let Some(vec) = out_members {
                    changed = true;
                    new_errors = Some(Some(vec));
                }
            }
            StepResult::Continue(_) | StepResult::NoMatch => {}
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let sup_step = step_active(active, Some("suppressed"));
        let err_step = step_active(active, Some("error"));

        enum RedactSlot<'b> {
            Unchanged(&'b LogError),
            Updated(LogError),
            Replaced(LogValue),
            Removed,
        }

        let eval_slot = |slot: &'a LogError,
                         step: StepResult<'_>,
                         ancestors: &mut Vec<u64>|
         -> RedactSlot<'a> {
            match step {
                StepResult::Matched => {
                    if remove {
                        RedactSlot::Removed
                    } else {
                        RedactSlot::Replaced(LogValue::String(censor.to_string()))
                    }
                }
                StepResult::Continue(next) => {
                    if slot.id.is_some_and(|id| ancestors.contains(&id)) {
                        RedactSlot::Replaced(LogValue::Circular)
                    } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                        RedactSlot::Replaced(LogValue::String("[Object]".to_string()))
                    } else {
                        match redact_error_cow(slot, &next, censor, remove, depth + 1, ancestors) {
                            Cow::Borrowed(_) => RedactSlot::Unchanged(slot),
                            Cow::Owned(redacted) => RedactSlot::Updated(redacted),
                        }
                    }
                }
                StepResult::NoMatch => RedactSlot::Unchanged(slot),
            }
        };

        let sup_res = eval_slot(sup, sup_step, error_ancestors);
        let err_res = eval_slot(primary, err_step, error_ancestors);

        match (sup_res, err_res) {
            (RedactSlot::Unchanged(_), RedactSlot::Unchanged(_)) => {}
            (RedactSlot::Unchanged(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.clone()), Box::new(e))));
            }
            (RedactSlot::Updated(s), RedactSlot::Unchanged(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e.clone()))));
            }
            (RedactSlot::Updated(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e))));
            }
            (s_slot, e_slot) => {
                changed = true;
                new_suppressed = Some(None);
                match s_slot {
                    RedactSlot::Unchanged(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s.clone())));
                    }
                    RedactSlot::Updated(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("suppressed".to_string(), v)),
                    RedactSlot::Removed => {}
                }
                match e_slot {
                    RedactSlot::Unchanged(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e.clone())));
                    }
                    RedactSlot::Updated(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("error".to_string(), v)),
                    RedactSlot::Removed => {}
                }
            }
        }
    }

    let props_cow = redact_map_cow(
        &err.properties,
        active,
        censor,
        remove,
        depth,
        error_ancestors,
    );
    if matches!(props_cow, Cow::Owned(_)) {
        changed = true;
    }

    if pushed_id {
        error_ancestors.pop();
    }

    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = props_cow.into_owned();
    for (k, v) in extra_props {
        properties.insert(k, v);
    }

    Cow::Owned(LogError {
        id: err.id,
        name: err.name.clone(),
        message: err.message.clone(),
        stack: err.stack.clone(),
        cause: new_cause.unwrap_or_else(|| err.cause.clone()),
        errors: new_errors.unwrap_or_else(|| err.errors.clone()),
        suppressed: new_suppressed.unwrap_or_else(|| err.suppressed.clone()),
        properties,
    })
}
