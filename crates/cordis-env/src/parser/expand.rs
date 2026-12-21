use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

/// Maximum byte length of a single expanded variable value.
///
/// Prevents exponential concatenation chains (e.g. `V0=${V1}${V1}`) from
/// exhausting heap memory or panicking during expansion.
pub(super) const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;

/// Maximum recursion depth allowed while expanding nested fallbacks and
/// referenced variable chains.
///
/// Prevents deeply nested fallback expressions (e.g. `${V0:-${V1:-...}}`) or
/// long acyclic variable chains (e.g. `V0=$V1`, `V1=$V2`, ...) from
/// overflowing the thread call stack.
pub const MAX_EXPANSION_DEPTH: usize = 64;

/// Sentinel stored in [`BraceIndex`] for `${` openers that have no matching `}`.
const UNMATCHED_BRACE: usize = usize::MAX;

/// Precomputed `(open_idx, close_idx)` pairs for `${...}` sequences in a single
/// value, stored in strictly ascending order of `open_idx`.
///
/// Built lazily on the first `${` encountered in a top-level value so flat
/// values and unbraced `$VAR` references incur zero allocation.
struct BraceIndex {
    pairs: Vec<(usize, usize)>,
}

impl BraceIndex {
    /// Scans `bytes` once with an explicit open-brace stack, matching the exact
    /// backslash escape rules (`\$`, `\\`, `\}`) used during expansion.
    fn build(bytes: &[u8]) -> Self {
        let mut pairs = Vec::new();
        let mut open_stack = Vec::new();
        let mut i = 0;
        let len = bytes.len();

        while i < len {
            if bytes[i] == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if bytes[i] == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                let pair_idx = pairs.len();
                pairs.push((i, UNMATCHED_BRACE));
                open_stack.push(pair_idx);
                i += 2;
                continue;
            }
            if bytes[i] == b'}'
                && let Some(pair_idx) = open_stack.pop()
            {
                pairs[pair_idx].1 = i;
            }
            i += 1;
        }

        Self { pairs }
    }

    /// Returns the matching `}` index for the `${` starting at `open_idx`,
    /// advancing `cursor` monotonically for O(1) amortized lookup.
    fn lookup(&self, open_idx: usize, cursor: &mut usize) -> Option<usize> {
        while *cursor < self.pairs.len() && self.pairs[*cursor].0 < open_idx {
            *cursor += 1;
        }
        if *cursor < self.pairs.len() && self.pairs[*cursor].0 == open_idx {
            let close = self.pairs[*cursor].1;
            *cursor += 1;
            if close != UNMATCHED_BRACE {
                return Some(close);
            }
        }
        None
    }
}

struct BraceCursor<'a> {
    index: &'a BraceIndex,
    cursor: &'a mut usize,
    base_offset: usize,
}

enum ExpandState {
    Expanding,
    Expanded(String),
}

struct ExpandContext<'a> {
    process_env: &'a BTreeMap<String, String>,
    raw_map: HashMap<&'a str, &'a str>,
    memo: HashMap<&'a str, ExpandState>,
}

/// Expands variable references in `parsed` entries against `process_env` and
/// previously expanded values, matching `dotenv-expand` + `@cordisjs/env` semantics.
///
/// Variables already present in `process_env` (including empty string `""`)
/// always take precedence over `.env` file values.
pub fn expand_env(
    parsed: &[(String, String)],
    process_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut raw_map: HashMap<&str, &str> = HashMap::with_capacity(parsed.len());
    for (k, v) in parsed {
        raw_map.insert(k.as_str(), v.as_str());
    }

    let mut ctx = ExpandContext {
        process_env,
        raw_map,
        memo: HashMap::with_capacity(parsed.len()),
    };

    for (key, _) in parsed {
        let key_str = key.as_str();
        // If process_env has a non-empty value, dotenv-expand keeps it;
        // if process_env has an empty value, we still re-apply process_env at the end.
        if let Some(existing) = process_env.get(key_str)
            && !existing.is_empty()
        {
            continue;
        }
        if matches!(ctx.memo.get(key_str), Some(ExpandState::Expanded(_))) {
            continue;
        }
        let raw_value = ctx.raw_map[key_str];
        ctx.memo.insert(key_str, ExpandState::Expanding);
        let mut out = String::with_capacity(raw_value.len().min(MAX_EXPANDED_VALUE_BYTES));
        let mut tainted = false;
        expand_value_into(raw_value, &mut out, &mut ctx, &mut tainted, None, 0);
        ctx.memo.insert(key_str, ExpandState::Expanded(out));
    }

    // Start from process_env so even empty-string process environment variables
    // take precedence over file values (mirrors packages/env/src/index.ts:L70-L75).
    let mut env = process_env.clone();
    for (key, state) in ctx.memo {
        if let ExpandState::Expanded(val) = state
            && !process_env.contains_key(key)
        {
            env.insert(key.to_string(), val);
        }
    }

    env
}

/// Appends `s` to `out` without exceeding `MAX_EXPANDED_VALUE_BYTES`,
/// truncating at a valid UTF-8 character boundary if needed.
///
/// Returns `true` if `out` has reached the cap and callers should stop scanning.
fn push_capped(out: &mut String, s: &str) -> bool {
    let remaining = MAX_EXPANDED_VALUE_BYTES.saturating_sub(out.len());
    if s.len() <= remaining {
        out.push_str(s);
        out.len() >= MAX_EXPANDED_VALUE_BYTES
    } else {
        let boundary = s.floor_char_boundary(remaining);
        out.push_str(&s[..boundary]);
        true
    }
}

/// Expands `input` into `out` using a lazily constructed [`BraceIndex`] shared
/// across recursive fallback slices via a monotonic `cursor` and `base_offset`.
///
/// Recursion across nested fallbacks (e.g. `${V0:-${V1:-...}}`) and referenced
/// variable chains is capped at [`MAX_EXPANSION_DEPTH`]. When the limit is
/// reached, `*tainted` is set so [`ExpandContext::memo`] never caches a
/// depth-truncated intermediate value.
fn expand_value_into(
    input: &str,
    out: &mut String,
    ctx: &mut ExpandContext<'_>,
    tainted: &mut bool,
    mut brace: Option<BraceCursor<'_>>,
    depth: usize,
) -> bool {
    if depth >= MAX_EXPANSION_DEPTH {
        *tainted = true;
        return true;
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut literal_start = 0;

    while i < len {
        if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
            if literal_start < i && push_capped(out, &input[literal_start..i]) {
                return true;
            }
            if push_capped(out, "$") {
                return true;
            }
            i += 2;
            literal_start = i;
            continue;
        }

        if bytes[i] != b'$' {
            i += 1;
            continue;
        }

        // Braced form: ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:+alt}, ${VAR+alt}
        if i + 1 < len && bytes[i + 1] == b'{' {
            let Some(ref mut brace) = brace else {
                if literal_start < i && push_capped(out, &input[literal_start..i]) {
                    return true;
                }
                let index = BraceIndex::build(&bytes[i..]);
                let mut local_cursor = 0;
                return expand_value_into(
                    &input[i..],
                    out,
                    ctx,
                    tainted,
                    Some(BraceCursor {
                        index: &index,
                        cursor: &mut local_cursor,
                        base_offset: 0,
                    }),
                    depth,
                );
            };
            if let Some(abs_close) = brace.index.lookup(brace.base_offset + i, brace.cursor) {
                let close = abs_close - brace.base_offset;
                if literal_start < i && push_capped(out, &input[literal_start..i]) {
                    return true;
                }
                let expr = &input[i + 2..close];
                let expr_brace = BraceCursor {
                    index: brace.index,
                    cursor: brace.cursor,
                    base_offset: brace.base_offset + i + 2,
                };
                if resolve_braced_expr(expr, out, ctx, tainted, expr_brace, depth) {
                    return true;
                }
                i = close + 1;
                literal_start = i;
                continue;
            }
        }

        // Unbraced form: $VAR
        if i + 1 < len && is_var_start(bytes[i + 1]) {
            if literal_start < i && push_capped(out, &input[literal_start..i]) {
                return true;
            }
            let start = i + 1;
            let mut end = start + 1;
            while end < len && is_var_continue(bytes[end]) {
                end += 1;
            }
            let var_name = &input[start..end];
            if let Some(val) = lookup_var(var_name, ctx, tainted, depth)
                && push_capped(out, &val)
            {
                return true;
            }
            i = end;
            literal_start = i;
            continue;
        }

        i += 1;
    }

    if literal_start < len {
        return push_capped(out, &input[literal_start..len]);
    }

    false
}

fn resolve_braced_expr(
    expr: &str,
    out: &mut String,
    ctx: &mut ExpandContext<'_>,
    tainted: &mut bool,
    brace: BraceCursor<'_>,
    depth: usize,
) -> bool {
    // Check for operators: `:-`, `-`, `:+`, `+`
    let mut op_pos: Option<(usize, &str)> = None;
    let bytes = expr.as_bytes();
    for idx in 0..bytes.len() {
        if bytes[idx] == b':' && idx + 1 < bytes.len() {
            if bytes[idx + 1] == b'-' {
                op_pos = Some((idx, ":-"));
                break;
            } else if bytes[idx + 1] == b'+' {
                op_pos = Some((idx, ":+"));
                break;
            }
        } else if bytes[idx] == b'-' {
            op_pos = Some((idx, "-"));
            break;
        } else if bytes[idx] == b'+' {
            op_pos = Some((idx, "+"));
            break;
        }
    }

    if let Some((pos, op)) = op_pos {
        let var_name = &expr[..pos];
        let fallback_start = pos + op.len();
        let fallback_raw = &expr[fallback_start..];
        let use_fallback = match lookup_var(var_name, ctx, tainted, depth) {
            Some(v) => match op {
                ":-" => {
                    if !v.is_empty() {
                        return push_capped(out, &v);
                    }
                    true
                }
                "-" => return push_capped(out, &v),
                ":+" => !v.is_empty(),
                "+" => true,
                _ => return false,
            },
            None => matches!(op, ":-" | "-"),
        };
        if use_fallback {
            let fallback_brace = BraceCursor {
                index: brace.index,
                cursor: brace.cursor,
                base_offset: brace.base_offset + fallback_start,
            };
            expand_value_into(
                fallback_raw,
                out,
                ctx,
                tainted,
                Some(fallback_brace),
                depth + 1,
            )
        } else {
            false
        }
    } else if let Some(val) = lookup_var(expr, ctx, tainted, depth) {
        push_capped(out, &val)
    } else {
        false
    }
}

/// Ensures `name` is expanded in `ctx.memo` when acyclic and within
/// [`MAX_EXPANSION_DEPTH`], returning an owned value only for cycle back-edges
/// or cycle-/depth-tainted intermediate evaluations that must not be cached for
/// other entry points.
fn expand_if_needed(
    name: &str,
    ctx: &mut ExpandContext<'_>,
    tainted: &mut bool,
    depth: usize,
) -> Option<String> {
    match ctx.memo.get(name) {
        Some(ExpandState::Expanded(_)) => return None,
        Some(ExpandState::Expanding) => {
            *tainted = true;
            return Some(String::new());
        }
        None => {}
    }

    if ctx.process_env.contains_key(name) {
        return None;
    }

    let (&key_ref, &raw) = ctx.raw_map.get_key_value(name)?;
    if depth >= MAX_EXPANSION_DEPTH {
        *tainted = true;
        return Some(String::new());
    }

    ctx.memo.insert(key_ref, ExpandState::Expanding);
    let mut out = String::with_capacity(raw.len().min(MAX_EXPANDED_VALUE_BYTES));
    let mut child_tainted = false;
    expand_value_into(raw, &mut out, ctx, &mut child_tainted, None, depth + 1);
    if child_tainted {
        *tainted = true;
        ctx.memo.remove(key_ref);
        Some(out)
    } else {
        ctx.memo.insert(key_ref, ExpandState::Expanded(out));
        None
    }
}

fn lookup_var<'a>(
    name: &str,
    ctx: &'a mut ExpandContext<'_>,
    tainted: &mut bool,
    depth: usize,
) -> Option<Cow<'a, str>> {
    if let Some(owned) = expand_if_needed(name, ctx, tainted, depth) {
        return Some(Cow::Owned(owned));
    }
    if let Some(ExpandState::Expanded(val)) = ctx.memo.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
    }
    if let Some(val) = ctx.process_env.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
    }
    None
}

fn is_var_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_var_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
