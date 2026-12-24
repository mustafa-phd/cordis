use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
  File,
  Directory,
  Symlink,
  Other,
}

wire_dto! {
  Stats { entry_type: EntryType, size: u64, mtime_ms: i64, mode: Option<u32>, ino: Option<u64>, dev: Option<u64>, version: Option<String> };
  DirEntry { name: String, entry_type: EntryType };
  MkdirRequest { path: String, recursive: bool };
  RemoveRequest { path: String, recursive: bool, force: bool };
  RenameRequest { from: String, to: String };
  ReadFileRequest { path: String };
  ReadFileResponse { data: Vec<u8> };
  ReadFileRangeRequest { path: String, offset: u64, length: u32 };
  ReadFileRangeResponse { data: Vec<u8>, eof: bool };
  ReadDirResponse { entries: Vec<DirEntry> };
  WriteFileRequest { path: String, data: Vec<u8> };
  WriteStreamOpenRequest { path: String };
  WriteStreamChunkRequest { stream_id: u64, chunk: Vec<u8> };
}
wire_dto! {
  copy WriteStreamOpenResponse { stream_id: u64 };
  copy WriteStreamChunkResponse { written: u32 };
  copy WriteStreamFinishRequest { stream_id: u64 };
  copy WriteStreamAbortRequest { stream_id: u64 };
  copy WriteStreamAbortResponse { aborted: bool };
}

pub type StatRequest = ReadFileRequest;
pub type ReadDirRequest = ReadFileRequest;
