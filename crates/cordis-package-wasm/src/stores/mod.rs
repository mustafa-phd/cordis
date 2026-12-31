#[cfg(feature = "wasi-cloud")]
mod blob;
mod kv;
mod variables;
mod wal;
#[cfg(feature = "wasi-cloud")]
pub(crate) use blob::BLOB_STREAM_CHUNK_BYTES;
#[cfg(feature = "wasi-cloud")]
pub use blob::{
  BlobBackend, BlobContainerMetadata, BlobObjectId, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobStore, BlobWriteStream, DEFAULT_MAX_BLOB_CONTAINER_BYTES, DEFAULT_MAX_BLOB_CONTAINERS,
  DEFAULT_MAX_BLOB_IN_FLIGHT_STREAMS, DEFAULT_MAX_BLOB_NAME_BYTES, DEFAULT_MAX_BLOB_OBJECT_BYTES, DEFAULT_MAX_BLOB_OBJECTS_PER_CONTAINER, DEFAULT_MAX_BLOB_TOTAL_BYTES, DEFAULT_MAX_BLOB_TOTAL_OBJECTS,
  FsBlobBackend, MemoryBlobBackend, validate_blob_name,
};
#[cfg(not(feature = "bridges"))]
pub(crate) use kv::DEFAULT_MAX_BATCH_ITEMS;
#[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
pub(crate) use kv::KvOpError;
#[cfg(feature = "bridge-timer")]
pub(crate) use kv::MAX_DURATION_MS;
#[cfg(feature = "bridges")]
pub use kv::{DEFAULT_MAX_BATCH_ITEMS, DEFAULT_MAX_BYTES_PER_STORE, DEFAULT_MAX_KEYS_PER_STORE, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_KEYS};
pub use kv::{KvBackend, KvBatchMutation, KvLoadedEntry, KvLoadedState, KvMutation, KvMutationRef, KvStore};
pub use variables::VariablesStore;
pub use wal::PostcardWalBackend;
