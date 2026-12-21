/// Circular byte buffer retaining at most the trailing `limit` bytes of UTF-8 output.
pub(super) struct TailRingBuffer {
    buf: Vec<u8>,
    limit: usize,
    head: usize,
    len: usize,
}

impl TailRingBuffer {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            head: 0,
            len: 0,
        }
    }

    pub(super) fn push_str(&mut self, chunk: &str) {
        let bytes = chunk.as_bytes();
        if self.limit == 0 || bytes.is_empty() {
            return;
        }

        if bytes.len() >= self.limit {
            let tail = &bytes[bytes.len() - self.limit..];
            self.buf.clear();
            self.buf.extend_from_slice(tail);
            self.head = 0;
            self.len = self.limit;
            return;
        }

        if self.buf.len() < self.limit {
            let space = self.limit - self.buf.len();
            if bytes.len() <= space {
                self.buf.extend_from_slice(bytes);
                self.len = self.buf.len();
                return;
            }
            self.buf.extend_from_slice(&bytes[..space]);
            let rem = &bytes[space..];
            self.buf[..rem.len()].copy_from_slice(rem);
            self.head = rem.len();
            self.len = self.limit;
            return;
        }

        let first = (self.limit - self.head).min(bytes.len());
        self.buf[self.head..self.head + first].copy_from_slice(&bytes[..first]);
        let rem = bytes.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&bytes[first..]);
            self.head = rem;
        } else {
            self.head = (self.head + first) % self.limit;
        }
    }

    pub(super) fn into_string(mut self) -> String {
        if self.len == 0 {
            return String::new();
        }
        if self.head != 0 {
            self.buf.rotate_left(self.head);
        }
        self.buf.truncate(self.len);
        bytes_to_utf8_tail(self.buf)
    }
}

impl std::fmt::Display for TailRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.len == 0 {
            return Ok(());
        }
        let mut linear = Vec::with_capacity(self.len);
        if self.head == 0 {
            linear.extend_from_slice(&self.buf[..self.len]);
        } else {
            linear.extend_from_slice(&self.buf[self.head..self.len]);
            linear.extend_from_slice(&self.buf[..self.head]);
        }
        f.write_str(&bytes_to_utf8_tail(linear))
    }
}

fn bytes_to_utf8_tail(mut bytes: Vec<u8>) -> String {
    let skip = bytes
        .iter()
        .take_while(|&&b| (b & 0b1100_0000) == 0b1000_0000)
        .count();
    if skip > 0 {
        bytes.drain(..skip);
    }
    String::from_utf8(bytes).expect("tail of valid UTF-8 after skipping continuation bytes")
}

/// Incremental UTF-8 decoder with a fixed 4-byte stack carry buffer.
///
/// Preserves multi-byte characters split across arbitrary read boundaries without
/// using `unsafe` or external dependencies.
#[derive(Default)]
pub(super) struct Utf8StreamDecoder {
    carry: [u8; 4],
    len: usize,
}

impl Utf8StreamDecoder {
    pub(super) fn decode(&mut self, mut input: &[u8], out: &mut String) {
        while self.len > 0 && !input.is_empty() {
            let take = input.len().min(self.carry.len() - self.len);
            self.carry[self.len..self.len + take].copy_from_slice(&input[..take]);
            let total = self.len + take;

            match std::str::from_utf8(&self.carry[..total]) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.len = 0;
                    input = &input[take..];
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&self.carry[..valid_up_to])
                            .expect("valid_up_to is guaranteed valid UTF-8");
                        out.push_str(valid);
                        let consumed_from_input = valid_up_to - self.len;
                        self.len = 0;
                        input = &input[consumed_from_input..];
                    } else if let Some(err_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        if err_len < self.len {
                            self.carry.copy_within(err_len..self.len, 0);
                            self.len -= err_len;
                        } else {
                            let consumed_from_input = err_len - self.len;
                            self.len = 0;
                            input = &input[consumed_from_input..];
                        }
                    } else {
                        self.len = total;
                        input = &input[take..];
                    }
                }
            }
        }

        while !input.is_empty() {
            match std::str::from_utf8(input) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&input[..valid_up_to])
                            .expect("valid_up_to is guaranteed valid UTF-8");
                        out.push_str(valid);
                    }
                    match err.error_len() {
                        Some(err_len) => {
                            out.push('\u{FFFD}');
                            input = &input[valid_up_to + err_len..];
                        }
                        None => {
                            let rem = &input[valid_up_to..];
                            self.carry[..rem.len()].copy_from_slice(rem);
                            self.len = rem.len();
                            break;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn finish(&mut self, out: &mut String) {
        if self.len > 0 {
            out.push('\u{FFFD}');
            self.len = 0;
        }
    }
}
