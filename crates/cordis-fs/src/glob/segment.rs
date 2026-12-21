#[derive(Debug, Clone)]
pub(super) enum GlobSegment {
    Globstar,
    Literal(String),
    Pattern(String),
}

#[inline]
fn next_segment(path: &str, pos: usize) -> (&str, Option<usize>) {
    match path[pos..].find('/') {
        Some(rel_slash) => (&path[pos..pos + rel_slash], Some(pos + rel_slash + 1)),
        None => (&path[pos..], None),
    }
}

pub(super) fn match_segments(pat: &[GlobSegment], path: &str) -> bool {
    let mut pi = 0;
    let mut pos: Option<usize> = Some(0);
    let mut star_pi: Option<usize> = None;
    let mut star_pos: Option<usize> = None;

    while let Some(cur_pos) = pos {
        if pi < pat.len() {
            match &pat[pi] {
                GlobSegment::Globstar => {
                    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
                        pi += 1;
                    }
                    if pi == pat.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_pos = Some(cur_pos);
                    continue;
                }
                GlobSegment::Literal(lit) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if lit == seg {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
                GlobSegment::Pattern(seg_pat) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if match_segment(seg_pat, seg) {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
            }
        }

        if let (Some(sp), Some(spos)) = (star_pi, star_pos) {
            let (_, next_star_pos) = next_segment(path, spos);
            star_pos = next_star_pos;
            pos = next_star_pos;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
        pi += 1;
    }
    pi == pat.len()
}

#[inline]
fn match_segment(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        match_segment_ascii(pattern.as_bytes(), text.as_bytes())
    } else {
        match_segment_utf8(pattern, text)
    }
}

fn match_segment_ascii(p: &[u8], t: &[u8]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    while pi < p.len() && p[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == p.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' => {
                    if pi + 1 < p.len() && p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => match match_bracket_ascii(&p[pi + 1..], t[ti]) {
                    Some((true, consumed)) => {
                        pi = pi + 1 + consumed;
                        ti += 1;
                        continue;
                    }
                    Some((false, _)) => {}
                    None => {
                        if t[ti] == b'[' {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                    }
                },
                pc => {
                    if pc == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_bracket_ascii(p: &[u8], ch: u8) -> Option<(bool, usize)> {
    let first = *p.first()?;
    let negated = matches!(first, b'!' | b'^');
    let mut i = usize::from(negated);
    let mut matched = false;
    let mut has_item = false;
    while i < p.len() {
        let c = p[i];
        if c == b']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        has_item = true;
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if c <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
            continue;
        }
        if c == ch {
            matched = true;
        }
        i += 1;
    }
    None
}

fn match_segment_utf8(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < text.len() {
        if pi < pattern.len() {
            let pc = pattern[pi..].chars().next().expect("valid utf-8 boundary");
            match pc {
                '*' => {
                    while pi < pattern.len() && p_bytes[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == pattern.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    pi += 1;
                    ti += tc.len_utf8();
                    continue;
                }
                '\\' => {
                    let next_pi = pi + 1;
                    if let Some(esc) = pattern[next_pi..].chars().next() {
                        let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                        if esc == tc {
                            pi = next_pi + esc.len_utf8();
                            ti += tc.len_utf8();
                            continue;
                        }
                    }
                }
                '[' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    match match_bracket(&pattern[pi + 1..], tc) {
                        Some((true, consumed)) => {
                            pi = pi + 1 + consumed;
                            ti += tc.len_utf8();
                            continue;
                        }
                        Some((false, _)) => {}
                        None => {
                            if tc == '[' {
                                pi += 1;
                                ti += 1;
                                continue;
                            }
                        }
                    }
                }
                _ => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    if pc == tc {
                        pi += pc.len_utf8();
                        ti += tc.len_utf8();
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            let tc = text[star_ti..]
                .chars()
                .next()
                .expect("valid utf-8 boundary");
            star_ti += tc.len_utf8();
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_bracket(p: &str, ch: char) -> Option<(bool, usize)> {
    let mut chars = p.char_indices().peekable();
    let (_, first) = *chars.peek()?;
    let negated = matches!(first, '!' | '^');
    if negated {
        chars.next();
    }
    let mut matched = false;
    let mut has_item = false;
    while let Some((idx, c)) = chars.next() {
        if c == ']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, idx + 1));
        }
        has_item = true;
        let mut lookahead = chars.clone();
        if let (Some((_, '-')), Some((_, end))) = (lookahead.next(), lookahead.next())
            && end != ']'
        {
            if c <= ch && ch <= end {
                matched = true;
            }
            chars.next();
            chars.next();
            continue;
        }
        if c == ch {
            matched = true;
        }
    }
    None
}
