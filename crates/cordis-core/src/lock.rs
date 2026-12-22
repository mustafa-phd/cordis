//! Poison-tolerant lock wrappers and fast Fx-style internal hash map.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::{
    Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn fast_hash_seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        h.finish()
    })
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FastBuildHasher(u64);

impl Default for FastBuildHasher {
    #[inline]
    fn default() -> Self {
        Self(fast_hash_seed())
    }
}

pub(crate) struct FastHasher {
    hash: u64,
}

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

macro_rules! impl_write_int {
    ($($method:ident: $ty:ty),+ $(,)?) => {
        $(
            #[inline]
            fn $method(&mut self, i: $ty) {
                self.mix(i as u64);
            }
        )+
    };
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, mut tail) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_ne_bytes(*chunk));
        }
        if tail.len() >= 4 {
            let (head, rest) = tail.split_at(4);
            self.mix(u64::from(u32::from_ne_bytes([
                head[0], head[1], head[2], head[3],
            ])));
            tail = rest;
        }
        if tail.len() >= 2 {
            let (head, rest) = tail.split_at(2);
            self.mix(u64::from(u16::from_ne_bytes([head[0], head[1]])));
            tail = rest;
        }
        if let Some(&b) = tail.first() {
            self.mix(u64::from(b));
        }
    }

    impl_write_int!(write_u8: u8, write_u16: u16, write_u32: u32, write_u64: u64, write_usize: usize);
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher { hash: self.0 }
    }
}

pub(crate) type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;

#[inline]
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[inline]
pub fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

#[inline]
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

struct ListNode<T> {
    generation: u64,
    value: Option<T>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe O(1) generational intrusive doubly-linked list.
pub(crate) struct IntrusiveList<T> {
    nodes: Vec<ListNode<T>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    next_generation: u64,
}

impl<T> Default for IntrusiveList<T> {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct IntrusiveListIter<'a, T> {
    nodes: &'a [ListNode<T>],
    cursor: Option<usize>,
}

impl<'a, T> Iterator for IntrusiveListIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(idx) = self.cursor {
            let node = &self.nodes[idx];
            self.cursor = node.next;
            if let Some(value) = node.value.as_ref() {
                return Some(value);
            }
        }
        None
    }
}

impl<T> IntrusiveList<T> {
    pub(crate) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            len: 0,
            next_generation: 1,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn iter(&self) -> IntrusiveListIter<'_, T> {
        IntrusiveListIter {
            nodes: &self.nodes,
            cursor: self.head,
        }
    }

    #[inline]
    pub(crate) fn insert_back(&mut self, value: T) -> (usize, u64) {
        self.insert(value, false)
    }

    pub(crate) fn insert(&mut self, value: T, prepend: bool) -> (usize, u64) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let (prev, next) = if prepend {
            (None, self.head)
        } else {
            (self.tail, None)
        };
        let idx = if let Some(slot) = self.free.pop() {
            let n = &mut self.nodes[slot];
            n.generation = generation;
            n.value = Some(value);
            n.prev = prev;
            n.next = next;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(ListNode {
                generation,
                value: Some(value),
                prev,
                next,
            });
            slot
        };
        if prepend {
            if let Some(h) = self.head {
                self.nodes[h].prev = Some(idx);
            } else {
                self.tail = Some(idx);
            }
            self.head = Some(idx);
        } else {
            if let Some(p) = self.tail {
                self.nodes[p].next = Some(idx);
            } else {
                self.head = Some(idx);
            }
            self.tail = Some(idx);
        }
        self.len += 1;
        (idx, generation)
    }

    pub(crate) fn remove(&mut self, idx: usize, generation: u64) -> Option<T> {
        let node = self.nodes.get_mut(idx)?;
        if node.generation != generation || node.value.is_none() {
            return None;
        }
        let value = node.value.take();
        let prev = node.prev.take();
        let next = node.next.take();
        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }
        self.len -= 1;
        self.free.push(idx);
        value
    }

    #[inline]
    pub(crate) fn last(&self) -> Option<&T> {
        self.nodes[self.tail?].value.as_ref()
    }

    pub(crate) fn pop_back(&mut self) -> Option<T> {
        let idx = self.tail?;
        let generation = self.nodes[idx].generation;
        self.remove(idx, generation)
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, idx: usize, generation: u64) -> Option<&mut T> {
        let n = self.nodes.get_mut(idx)?;
        if n.generation == generation {
            n.value.as_mut()
        } else {
            None
        }
    }

    pub(crate) fn drain_front(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.len);
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let n = &mut self.nodes[idx];
            cursor = n.next.take();
            n.prev = None;
            if let Some(v) = n.value.take() {
                out.push(v);
            }
            self.free.push(idx);
        }
        self.head = None;
        self.tail = None;
        self.len = 0;
        out
    }

    pub(crate) fn for_each_mut(&mut self, mut f: impl FnMut(&mut T)) {
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let next = self.nodes[idx].next;
            if let Some(v) = self.nodes[idx].value.as_mut() {
                f(v);
            }
            cursor = next;
        }
    }

    pub(crate) fn drain_back(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.len);
        let mut cursor = self.tail;
        while let Some(idx) = cursor {
            let n = &mut self.nodes[idx];
            cursor = n.prev.take();
            n.next = None;
            if let Some(v) = n.value.take() {
                out.push(v);
            }
            self.free.push(idx);
        }
        self.head = None;
        self.tail = None;
        self.len = 0;
        out
    }
}
