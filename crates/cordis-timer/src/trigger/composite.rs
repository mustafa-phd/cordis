use super::{CustomTrigger, Trigger, TriggerContext};
#[cfg(feature = "cron-tz")]
use crate::cron::CronError;
#[cfg(feature = "cron-tz")]
use crate::tz::{CronTimeZone, DstPolicy};

/// Default maximum lockstep advance iterations for [`AndTrigger`] before returning `None`.
pub const DEFAULT_AND_TRIGGER_MAX_STEPS: usize = 10_000;

#[cfg(feature = "cron-tz")]
fn propagate_timezone_options(triggers: &[CustomTrigger], timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Option<Vec<CustomTrigger>>, CronError> {
  ret_if!(timezone.is_none() && dst_policy.is_none(), Ok(None));
  let mut updated = Vec::with_capacity(triggers.len());
  let mut changed = false;
  for t in triggers {
    let next = t.apply_timezone_options(timezone, dst_policy)?;
    changed |= next != *t;
    updated.push(next);
  }
  Ok(changed.then_some(updated))
}

/// Composite [`Trigger`] that fires at the earliest next timestamp across all non-exhausted children.
///
/// Exhausts (returns `None`) only when empty or when every child returns `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrTrigger {
  triggers: Vec<CustomTrigger>,
}

impl OrTrigger {
  /// Creates an [`OrTrigger`] combining the given child triggers.
  pub fn new(triggers: impl IntoIterator<Item = CustomTrigger>) -> Self {
    Self { triggers: triggers.into_iter().collect() }
  }

  /// Returns the child triggers.
  pub fn triggers(&self) -> &[CustomTrigger] {
    &self.triggers
  }

  /// Converts this trigger into a [`CustomTrigger`].
  pub fn into_custom(self) -> CustomTrigger {
    CustomTrigger::new(self)
  }
}

impl From<OrTrigger> for CustomTrigger {
  fn from(trigger: OrTrigger) -> Self {
    trigger.into_custom()
  }
}

impl Trigger for OrTrigger {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    self.triggers.iter().filter_map(|t| t.as_trigger().next_fire_ms(ctx)).min()
  }

  #[cfg(feature = "cron-tz")]
  fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Option<CustomTrigger>, CronError> {
    Ok(propagate_timezone_options(&self.triggers, timezone, dst_policy)?.map(|triggers| Self { triggers }.into_custom()))
  }
}

/// Composite [`Trigger`] that fires only when all child triggers agree on the same timestamp.
///
/// Advances lagging children in lockstep up to `max_steps` iterations (default [`DEFAULT_AND_TRIGGER_MAX_STEPS`]),
/// returning `None` if empty, if any child exhausts, or if no common timestamp is found within the step cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndTrigger {
  triggers: Vec<CustomTrigger>,
  max_steps: usize,
}

impl AndTrigger {
  /// Creates an [`AndTrigger`] intersecting the given child triggers with [`DEFAULT_AND_TRIGGER_MAX_STEPS`].
  pub fn new(triggers: impl IntoIterator<Item = CustomTrigger>) -> Self {
    Self { triggers: triggers.into_iter().collect(), max_steps: DEFAULT_AND_TRIGGER_MAX_STEPS }
  }

  /// Sets the maximum number of lockstep advance iterations (clamped to at least `1`).
  pub const fn with_max_steps(mut self, max_steps: usize) -> Self {
    self.max_steps = if max_steps == 0 { 1 } else { max_steps };
    self
  }

  /// Returns the child triggers.
  pub fn triggers(&self) -> &[CustomTrigger] {
    &self.triggers
  }

  /// Returns the configured maximum lockstep advance iterations.
  pub const fn max_steps(&self) -> usize {
    self.max_steps
  }

  /// Converts this trigger into a [`CustomTrigger`].
  pub fn into_custom(self) -> CustomTrigger {
    CustomTrigger::new(self)
  }
}

impl From<AndTrigger> for CustomTrigger {
  fn from(trigger: AndTrigger) -> Self {
    trigger.into_custom()
  }
}

impl Trigger for AndTrigger {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    let len = self.triggers.len();
    ret_if!(len == 0, None);
    if len == 1 {
      return self.triggers[0].as_trigger().next_fire_ms(ctx);
    }

    let mut target = self.triggers[0].as_trigger().next_fire_ms(ctx)?;
    let mut matched = 1usize;
    let mut matched_idx = 0usize;
    for (idx, trig) in self.triggers.iter().enumerate().skip(1) {
      let cand = trig.as_trigger().next_fire_ms(ctx)?;
      if cand == target {
        matched += 1;
      } else if cand > target {
        target = cand;
        matched = 1;
        matched_idx = idx;
      }
    }
    if matched == len {
      return Some(target);
    }

    let mut steps = 0usize;
    matched = 1;
    let mut idx = (matched_idx + 1) % len;
    while steps < self.max_steps {
      let child_ctx = TriggerContext { now_ms: target, last_scheduled_ms: target.checked_sub(1), ..*ctx };
      let cand = self.triggers[idx].as_trigger().next_fire_ms(&child_ctx)?;
      steps += 1;
      if cand < target {
        return None;
      }
      if cand == target {
        matched += 1;
        if matched == len {
          return Some(target);
        }
      } else {
        target = cand;
        matched = 1;
      }
      idx = (idx + 1) % len;
    }
    None
  }

  #[cfg(feature = "cron-tz")]
  fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Option<CustomTrigger>, CronError> {
    Ok(propagate_timezone_options(&self.triggers, timezone, dst_policy)?.map(|triggers| Self { triggers, max_steps: self.max_steps }.into_custom()))
  }
}
