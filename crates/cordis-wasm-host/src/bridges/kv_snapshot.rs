use super::kv::{KvBucket, KvEntry, KvStoreLimits, now_utc_ms};
use serde::Serialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, RwLock};

/// Unambiguous header prefix for v2 `postcard` KV snapshots carrying optional per-key
/// UTC expiration timestamps. A valid v1 `postcard` map starting with `0x00` has length 0
/// and zero trailing bytes, so this prefix can never collide with a valid v1 snapshot.
pub(super) const KV_SNAPSHOT_V2_MAGIC: &[u8] = &[0x00, b'C', b'K', b'V', 2];

/// Positional `postcard` wire entry stored inside a v2 KV snapshot.
#[derive(Serialize)]
pub(super) struct KvSnapshotEntry {
    pub value: Vec<u8>,
    pub expires_at_ms: Option<u64>,
}

/// Decodes a `postcard`-encoded KV snapshot (v2 with optional TTL timestamps or legacy v1
/// `BTreeMap<String, BTreeMap<String, Vec<u8>>>` wire format) while enforcing every quota in
/// [`KvStoreLimits`] during deserialization, skipping expired entries, and rejecting trailing bytes.
#[doc(hidden)]
pub fn decode_bounded_snapshot(
    bytes: &[u8],
    limits: &KvStoreLimits,
) -> Result<HashMap<String, Arc<RwLock<KvBucket>>>, String> {
    let (version_v2, payload) = if bytes.starts_with(KV_SNAPSHOT_V2_MAGIC) {
        (true, &bytes[KV_SNAPSHOT_V2_MAGIC.len()..])
    } else {
        (false, bytes)
    };
    let now_ms = now_utc_ms();
    let mut quota_error: Option<String> = None;
    let mut deserializer = postcard::Deserializer::from_bytes(payload);
    let loaded = BoundedSnapshotSeed {
        limits,
        version_v2,
        now_ms,
        quota_error: &mut quota_error,
    }
    .deserialize(&mut deserializer)
    .map_err(|err| quota_error.unwrap_or_else(|| err.to_string()))?;
    let trailing = deserializer.finalize().map_err(|err| err.to_string())?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding.to_string());
    }
    Ok(loaded)
}

fn fail_quota<E: de::Error>(slot: &mut Option<String>, msg: String) -> E {
    *slot = Some(msg);
    E::custom("kv snapshot quota exceeded")
}

struct BoundedSnapshotSeed<'a> {
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BoundedSnapshotSeed<'_> {
    type Value = HashMap<String, Arc<RwLock<KvBucket>>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(BoundedSnapshotVisitor {
            limits: self.limits,
            version_v2: self.version_v2,
            now_ms: self.now_ms,
            quota_error: self.quota_error,
        })
    }
}

struct BoundedSnapshotVisitor<'a> {
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for BoundedSnapshotVisitor<'_> {
    type Value = HashMap<String, Arc<RwLock<KvBucket>>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of KV store names to entry maps")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if let Some(hint) = map.size_hint()
            && hint > self.limits.max_stores
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot store count ({hint}) exceeds max_stores ({})",
                    self.limits.max_stores
                ),
            ));
        }
        let initial_cap = map.size_hint().unwrap_or(0).min(self.limits.max_stores);
        let mut loaded: HashMap<String, Arc<RwLock<KvBucket>>> =
            HashMap::with_capacity(initial_cap);
        let mut seen_stores = 0usize;

        while let Some(store_name) = map.next_key::<String>()? {
            seen_stores = seen_stores.saturating_add(1);
            if seen_stores > self.limits.max_stores
                || (!loaded.contains_key(&store_name) && loaded.len() >= self.limits.max_stores)
            {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot exceeds max_stores ({})",
                        self.limits.max_stores
                    ),
                ));
            }
            let bucket = map.next_value_seed(BoundedBucketSeed {
                store_name: &store_name,
                limits: self.limits,
                version_v2: self.version_v2,
                now_ms: self.now_ms,
                quota_error: self.quota_error,
            })?;
            if !bucket.entries.is_empty() {
                loaded.insert(store_name, Arc::new(RwLock::new(bucket)));
            }
        }
        Ok(loaded)
    }
}

struct BoundedBucketSeed<'a> {
    store_name: &'a str,
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BoundedBucketSeed<'_> {
    type Value = KvBucket;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(BoundedBucketVisitor {
            store_name: self.store_name,
            limits: self.limits,
            version_v2: self.version_v2,
            now_ms: self.now_ms,
            quota_error: self.quota_error,
        })
    }
}

struct BoundedBucketVisitor<'a> {
    store_name: &'a str,
    limits: &'a KvStoreLimits,
    version_v2: bool,
    now_ms: u64,
    quota_error: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for BoundedBucketVisitor<'_> {
    type Value = KvBucket;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of KV keys to values")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if let Some(hint) = map.size_hint()
            && hint > self.limits.max_entries_per_store
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot store \"{}\" exceeds max_entries_per_store ({})",
                    self.store_name, self.limits.max_entries_per_store
                ),
            ));
        }
        let initial_cap = map
            .size_hint()
            .unwrap_or(0)
            .min(self.limits.max_entries_per_store);
        let mut bucket = KvBucket {
            entries: HashMap::with_capacity(initial_cap),
            sorted_keys: BTreeSet::new(),
            total_bytes: 0,
            next_version: 0,
            removed: false,
        };
        let mut seen_entries = 0usize;

        while let Some(key) = map.next_key_seed(BoundedKeySeed {
            store_name: self.store_name,
            max_len: self.limits.max_key_bytes,
            quota_error: self.quota_error,
        })? {
            seen_entries = seen_entries.saturating_add(1);
            if seen_entries > self.limits.max_entries_per_store
                || (!bucket.entries.contains_key(&key)
                    && bucket.entries.len() >= self.limits.max_entries_per_store)
            {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot store \"{}\" exceeds max_entries_per_store ({})",
                        self.store_name, self.limits.max_entries_per_store
                    ),
                ));
            }
            let (value, expires_at_ms) = if self.version_v2 {
                map.next_value_seed(BoundedV2EntrySeed {
                    store_name: self.store_name,
                    key: &key,
                    max_len: self.limits.max_value_bytes,
                    quota_error: self.quota_error,
                })?
            } else {
                let value = map.next_value_seed(BoundedValueSeed {
                    store_name: self.store_name,
                    key: &key,
                    max_len: self.limits.max_value_bytes,
                    quota_error: self.quota_error,
                })?;
                (value, None)
            };

            if expires_at_ms.is_some_and(|exp| self.now_ms >= exp) {
                if let Some(prev) = bucket.entries.remove(&key) {
                    bucket.sorted_keys.remove(&key);
                    let prev_bytes = key.len().saturating_add(prev.value.len());
                    bucket.total_bytes = bucket.total_bytes.saturating_sub(prev_bytes);
                }
                continue;
            }

            let entry_bytes = key.len().saturating_add(value.len());
            let version = bucket.alloc_version();
            let entry = KvEntry {
                value,
                expires_at_ms,
                version,
            };
            match bucket.entries.entry(key) {
                Entry::Occupied(mut occupied) => {
                    let old_bytes = occupied
                        .key()
                        .len()
                        .saturating_add(occupied.get().value.len());
                    let next_total = bucket
                        .total_bytes
                        .saturating_sub(old_bytes)
                        .saturating_add(entry_bytes);
                    if next_total > self.limits.max_total_bytes_per_store {
                        return Err(fail_quota(
                            self.quota_error,
                            format!(
                                "kv snapshot store \"{}\" exceeds max_total_bytes_per_store ({})",
                                self.store_name, self.limits.max_total_bytes_per_store
                            ),
                        ));
                    }
                    bucket.total_bytes = next_total;
                    *occupied.get_mut() = entry;
                }
                Entry::Vacant(vacant) => {
                    let next_total = bucket.total_bytes.saturating_add(entry_bytes);
                    if next_total > self.limits.max_total_bytes_per_store {
                        return Err(fail_quota(
                            self.quota_error,
                            format!(
                                "kv snapshot store \"{}\" exceeds max_total_bytes_per_store ({})",
                                self.store_name, self.limits.max_total_bytes_per_store
                            ),
                        ));
                    }
                    bucket.total_bytes = next_total;
                    bucket.sorted_keys.insert(vacant.key().clone());
                    vacant.insert(entry);
                }
            }
        }
        Ok(bucket)
    }
}

struct BoundedV2EntrySeed<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BoundedV2EntrySeed<'_> {
    type Value = (Vec<u8>, Option<u64>);

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_struct(
            "KvSnapshotEntry",
            &["value", "expires_at_ms"],
            BoundedV2EntryVisitor {
                store_name: self.store_name,
                key: self.key,
                max_len: self.max_len,
                quota_error: self.quota_error,
            },
        )
    }
}

struct BoundedV2EntryVisitor<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for BoundedV2EntryVisitor<'_> {
    type Value = (Vec<u8>, Option<u64>);

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a v2 KV snapshot entry (value, expires_at_ms)")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let value = seq
            .next_element_seed(BoundedValueSeed {
                store_name: self.store_name,
                key: self.key,
                max_len: self.max_len,
                quota_error: self.quota_error,
            })?
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let expires_at_ms = seq
            .next_element::<Option<u64>>()?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        Ok((value, expires_at_ms))
    }
}

struct BoundedKeySeed<'a> {
    store_name: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BoundedKeySeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(BoundedKeyVisitor {
            store_name: self.store_name,
            max_len: self.max_len,
            quota_error: self.quota_error,
        })
    }
}

struct BoundedKeyVisitor<'a> {
    store_name: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl Visitor<'_> for BoundedKeyVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a UTF-8 KV key string")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot key in store \"{}\" ({} bytes) exceeds max_key_bytes ({})",
                    self.store_name,
                    value.len(),
                    self.max_len
                ),
            ));
        }
        Ok(value.to_owned())
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot key in store \"{}\" ({} bytes) exceeds max_key_bytes ({})",
                    self.store_name,
                    value.len(),
                    self.max_len
                ),
            ));
        }
        Ok(value)
    }
}

struct BoundedValueSeed<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = Vec<u8>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(BoundedValueVisitor {
            store_name: self.store_name,
            key: self.key,
            max_len: self.max_len,
            quota_error: self.quota_error,
        })
    }
}

struct BoundedValueVisitor<'a> {
    store_name: &'a str,
    key: &'a str,
    max_len: usize,
    quota_error: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for BoundedValueVisitor<'_> {
    type Value = Vec<u8>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a byte sequence KV value")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if let Some(hint) = seq.size_hint()
            && hint > self.max_len
        {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot entry \"{}\" in store \"{}\" ({hint} bytes) exceeds max_value_bytes ({})",
                    self.key, self.store_name, self.max_len
                ),
            ));
        }
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max_len));
        while let Some(byte) = seq.next_element::<u8>()? {
            if out.len() >= self.max_len {
                return Err(fail_quota(
                    self.quota_error,
                    format!(
                        "kv snapshot entry \"{}\" in store \"{}\" exceeds max_value_bytes ({})",
                        self.key, self.store_name, self.max_len
                    ),
                ));
            }
            out.push(byte);
        }
        Ok(out)
    }

    fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot entry \"{}\" in store \"{}\" ({} bytes) exceeds max_value_bytes ({})",
                    self.key,
                    self.store_name,
                    value.len(),
                    self.max_len
                ),
            ));
        }
        Ok(value.to_vec())
    }

    fn visit_byte_buf<E>(self, value: Vec<u8>) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.len() > self.max_len {
            return Err(fail_quota(
                self.quota_error,
                format!(
                    "kv snapshot entry \"{}\" in store \"{}\" ({} bytes) exceeds max_value_bytes ({})",
                    self.key,
                    self.store_name,
                    value.len(),
                    self.max_len
                ),
            ));
        }
        Ok(value)
    }
}
