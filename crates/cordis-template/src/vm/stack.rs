use crate::value::TemplateValue;

#[derive(Debug, Clone)]
pub(super) struct TrackedValue {
    pub(super) value: TemplateValue,
    pub(super) weight: usize,
}

impl TrackedValue {
    #[inline]
    pub(super) const fn scalar(value: TemplateValue) -> Self {
        Self { value, weight: 1 }
    }

    #[inline]
    pub(super) fn string(s: String) -> Self {
        let weight = s.len().max(1);
        Self {
            value: TemplateValue::String(s),
            weight,
        }
    }
}

#[derive(Debug)]
pub(super) enum StackValue<'a> {
    Owned(TrackedValue),
    Borrowed(&'a TemplateValue),
}

impl<'a> StackValue<'a> {
    #[inline]
    pub(super) fn as_ref(&self) -> &TemplateValue {
        match self {
            Self::Owned(tracked) => &tracked.value,
            Self::Borrowed(val) => val,
        }
    }
}

const INLINE_STACK_CAP: usize = 8;

/// Hybrid inline/heap operand stack supporting borrowed [`StackValue`] entries with zero heap
/// allocations for normal template expressions (depth <= 8).
#[derive(Debug)]
pub(super) struct OperandStack<'a> {
    inline: [Option<StackValue<'a>>; INLINE_STACK_CAP],
    inline_len: usize,
    overflow: Vec<StackValue<'a>>,
}

impl<'a> Default for OperandStack<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> OperandStack<'a> {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            inline: [const { None }; INLINE_STACK_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn with_capacity(cap: usize) -> Self {
        let overflow = if cap > INLINE_STACK_CAP {
            Vec::with_capacity(cap - INLINE_STACK_CAP)
        } else {
            Vec::new()
        };
        Self {
            inline: [const { None }; INLINE_STACK_CAP],
            inline_len: 0,
            overflow,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.inline_len + self.overflow.len()
    }

    #[inline]
    pub(super) fn push(&mut self, val: StackValue<'a>) {
        if self.inline_len < INLINE_STACK_CAP && self.overflow.is_empty() {
            self.inline[self.inline_len] = Some(val);
            self.inline_len += 1;
        } else {
            self.overflow.push(val);
        }
    }

    #[inline]
    pub(super) fn pop(&mut self) -> Option<StackValue<'a>> {
        if let Some(val) = self.overflow.pop() {
            return Some(val);
        }
        if self.inline_len > 0 {
            self.inline_len -= 1;
            return self.inline[self.inline_len].take();
        }
        None
    }

    #[inline]
    pub(super) fn last(&self) -> Option<&StackValue<'a>> {
        if let Some(val) = self.overflow.last() {
            return Some(val);
        }
        if self.inline_len > 0 {
            return self.inline[self.inline_len - 1].as_ref();
        }
        None
    }

    pub(super) fn pop_n(&mut self, n: usize) -> Vec<StackValue<'a>> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(val) = self.pop() {
                out.push(val);
            }
        }
        out.reverse();
        out
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.overflow.clear();
        for slot in &mut self.inline[..self.inline_len] {
            *slot = None;
        }
        self.inline_len = 0;
    }
}

/// Scoped read-only local variable environment supporting zero-clone `{#each}` loop frames.
#[derive(Debug)]
#[doc(hidden)]
pub enum LocalEnv<'a> {
    Base(&'a [TemplateValue]),
    LoopFrame {
        parent: &'a LocalEnv<'a>,
        item_slot: u16,
        item: &'a TemplateValue,
        index_slot: Option<u16>,
        index: TemplateValue,
    },
}

impl LocalEnv<'_> {
    #[inline]
    pub(crate) fn get(&self, slot: usize) -> Option<&TemplateValue> {
        let mut cur = self;
        loop {
            match cur {
                Self::Base(slice) => return slice.get(slot),
                Self::LoopFrame {
                    parent,
                    item_slot,
                    item,
                    index_slot,
                    index,
                } => {
                    if let Some(idx_slot) = *index_slot
                        && slot == usize::from(idx_slot)
                    {
                        return Some(index);
                    }
                    if slot == usize::from(*item_slot) {
                        return Some(*item);
                    }
                    cur = parent;
                }
            }
        }
    }
}
