//! An arena threaded with a doubly linked list.
//!
//! Insert at either end, look up, remove and pop are all O(1); growth is
//! amortised by `Vec`. Keys carry a version, so a key kept after its value was
//! removed never reaches the value that reused the slot.

const NIL: u32 = u32::MAX;

/// Address of one value in a [`Chain`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    index: u32,
    version: u32,
}

impl Key {
    /// Pack the key into one integer, for logs and records.
    #[inline]
    pub fn as_u64(self) -> u64 {
        (u64::from(self.version) << 32) | u64::from(self.index)
    }
}

struct Node<T> {
    version: u32,
    prev: u32,
    next: u32,
    value: Option<T>,
}

/// Ordered collection with constant-time edits.
pub struct Chain<T> {
    nodes: Vec<Node<T>>,
    free: u32,
    head: u32,
    tail: u32,
    len: usize,
}

impl<T> Default for Chain<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Chain<T> {
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: NIL,
            head: NIL,
            tail: NIL,
            len: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of allocated backing slots (live + free) in the arena.
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.nodes.len()
    }

    fn allocate(&mut self, value: T) -> u32 {
        self.len += 1;
        if self.free != NIL {
            let index = self.free;
            let node = &mut self.nodes[index as usize];
            self.free = node.next;
            node.value = Some(value);
            return index;
        }
        let index = u32::try_from(self.nodes.len()).unwrap_or(NIL);
        assert!(index != NIL, "a chain holds fewer than u32::MAX values");
        self.nodes.push(Node {
            version: 0,
            prev: NIL,
            next: NIL,
            value: Some(value),
        });
        index
    }

    #[inline]
    fn key(&self, index: u32) -> Key {
        Key {
            index,
            version: self.nodes[index as usize].version,
        }
    }

    pub fn push_back(&mut self, value: T) -> Key {
        let index = self.allocate(value);
        let tail = self.tail;
        let node = &mut self.nodes[index as usize];
        node.prev = tail;
        node.next = NIL;
        if tail == NIL {
            self.head = index;
        } else {
            self.nodes[tail as usize].next = index;
        }
        self.tail = index;
        self.key(index)
    }

    pub fn push_front(&mut self, value: T) -> Key {
        let index = self.allocate(value);
        let head = self.head;
        let node = &mut self.nodes[index as usize];
        node.prev = NIL;
        node.next = head;
        if head == NIL {
            self.tail = index;
        } else {
            self.nodes[head as usize].prev = index;
        }
        self.head = index;
        self.key(index)
    }

    #[inline]
    pub fn get(&self, key: Key) -> Option<&T> {
        let node = self.nodes.get(key.index as usize)?;
        if node.version == key.version {
            node.value.as_ref()
        } else {
            None
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
        let node = self.nodes.get_mut(key.index as usize)?;
        if node.version == key.version {
            node.value.as_mut()
        } else {
            None
        }
    }

    pub fn remove(&mut self, key: Key) -> Option<T> {
        let free = self.free;
        let node = self.nodes.get_mut(key.index as usize)?;
        if node.version != key.version {
            return None;
        }
        let value = node.value.take()?;
        let (prev, next) = (node.prev, node.next);
        node.version = node.version.wrapping_add(1);
        node.prev = NIL;
        node.next = free;
        self.free = key.index;
        self.len -= 1;
        if prev == NIL {
            self.head = next;
        } else {
            self.nodes[prev as usize].next = next;
        }
        if next == NIL {
            self.tail = prev;
        } else {
            self.nodes[next as usize].prev = prev;
        }
        Some(value)
    }

    pub fn pop_back(&mut self) -> Option<T> {
        if self.tail == NIL {
            return None;
        }
        let key = self.key(self.tail);
        self.remove(key)
    }

    /// Visit values from front to back.
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            chain: self,
            next: self.head,
        }
    }
}

/// Front-to-back iterator over a [`Chain`].
pub struct Iter<'a, T> {
    chain: &'a Chain<T>,
    next: u32,
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Key, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == NIL {
            return None;
        }
        let index = self.next;
        let node = &self.chain.nodes[index as usize];
        self.next = node.next;
        node.value.as_ref().map(|value| {
            (
                Key {
                    index,
                    version: node.version,
                },
                value,
            )
        })
    }
}

impl<'a, T> IntoIterator for &'a Chain<T> {
    type Item = (Key, &'a T);
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
        self.iter()
    }
}
