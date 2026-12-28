#![forbid(unsafe_code)]

/// Strip ANSI escape sequences, control characters, bidi overrides, zero-width
/// markers, and Unicode tag characters from untrusted text.
///
/// Preserves `\n` and `\t` so readable formatting stays intact.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            skip_escape_sequence(&mut chars, &mut out);
            continue;
        }
        if is_disallowed_char(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Strip unsafe characters and collapse line breaks (`\n`, U+2028, U+2029) and
/// tabs into single spaces so untrusted strings cannot forge extra lines in
/// pointers, notices, or errors.
#[must_use]
pub fn sanitize_single_line(input: &str) -> String {
    sanitize_text(input)
        .chars()
        .map(|ch| {
            if matches!(ch, '\n' | '\t' | '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

/// Same as [`sanitize_single_line`], keeping at most `max_chars` Unicode scalar
/// values from the cleaned text and appending `...` when truncated (up to
/// `max_chars + 3` chars).
#[must_use]
pub fn sanitize_single_line_capped(input: &str, max_chars: usize) -> String {
    let cleaned = sanitize_single_line(input);
    let mut chars = cleaned.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Neutralize literal `<untrusted-note` and `</untrusted-note` tags inside
/// note text so untrusted content cannot break out of or spoof the wrapper.
#[must_use]
pub fn escape_wrapper_tags(input: &str) -> String {
    let target = b"untrusted-note";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<'
            && input
                .get(i + 1..)
                .is_some_and(|rest| matches_wrapper_tag_prefix(rest, target))
        {
            out.push_str("&lt;");
            i += 1;
            continue;
        }
        let Some(slice) = input.get(i..) else {
            break;
        };
        let Some(ch) = slice.chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Return `true` if `text` starts with `prefix`, comparing ASCII bytes case-insensitively.
#[must_use]
pub(crate) fn starts_with_ascii_ci(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Append `value` to `list` only when an equal entry is not already present.
pub(crate) fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|existing| existing == &value) {
        list.push(value);
    }
}

fn matches_wrapper_tag_prefix(rest: &str, target: &[u8]) -> bool {
    let after_ws = rest.trim_start_matches(char::is_whitespace);
    let after_slash = after_ws
        .strip_prefix('/')
        .map_or(after_ws, |s| s.trim_start_matches(char::is_whitespace));
    after_slash
        .as_bytes()
        .get(..target.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(target))
}

fn skip_escape_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    match chars.peek().copied() {
        // CSI: ESC [ params intermediates final_byte(@..~)
        Some('[') => {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        }
        // OSC: ESC ] ... (BEL, ST, or newline to limit loss on unterminated sequences)
        Some(']') => {
            chars.next();
            while let Some(next) = chars.next() {
                if next == '\x07' {
                    break;
                }
                if next == '\n' {
                    out.push('\n');
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
        }
        // Two-byte escape sequence (consume next char if present).
        Some(_) => {
            chars.next();
        }
        None => {}
    }
}

fn is_disallowed_char(ch: char) -> bool {
    matches!(
        ch,
        '\x00'..='\x08'
            | '\x0b'..='\x1f'
            | '\x7f'..='\u{009f}'
            | '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}'
    )
}
