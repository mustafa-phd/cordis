/// Append `chunk` to `buf`, keeping at most the trailing `limit` bytes on a UTF-8 char boundary.
pub(super) fn push_tail(buf: &mut String, chunk: &str, limit: usize) {
    if limit == 0 {
        buf.clear();
        return;
    }
    buf.push_str(chunk);
    if buf.len() > limit {
        let mut cut = buf.len() - limit;
        while cut < buf.len() && !buf.is_char_boundary(cut) {
            cut += 1;
        }
        buf.drain(..cut);
    }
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
