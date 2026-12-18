//! The segment glob of the migration rules: one word, a word prefix, a word inside a word,
//! or the remaining words.

/// Matches the documented segment glob against a complete flattened command.
pub(super) fn glob_matches(pattern: &str, words: &[&str]) -> bool {
    glob_parts(&pattern.split_whitespace().collect::<Vec<_>>(), words)
}

/// Recursive glob matcher supporting one-word and remaining-words wildcards.
fn glob_parts(pattern: &[&str], words: &[&str]) -> bool {
    match (pattern, words) {
        ([], []) => true,
        ([], [_first, ..]) => false,
        (["**", rest @ ..], remaining) => {
            glob_parts(rest, remaining)
                || remaining
                    .split_first()
                    .is_some_and(|(_first, tail)| glob_parts(pattern, tail))
        }
        ([_first, ..], []) => false,
        ([expected, rest @ ..], [actual, tail @ ..]) => {
            segment_matches(expected, actual) && glob_parts(rest, tail)
        }
    }
}

/// Matches one exact, wildcard, prefix-wildcard or containing-wildcard segment.
///
/// The letter case is ignored: the catalog reads a command's keywords in any case, so a rule for
/// a word holds the same line written `UPSTREAM`.
fn segment_matches(expected: &str, seen: &str) -> bool {
    let pattern = expected.to_ascii_lowercase();
    let actual = seen.to_ascii_lowercase();
    pattern == "*"
        || pattern == actual
        || pattern.strip_suffix('*').is_some_and(|prefix| {
            prefix.strip_prefix('*').map_or_else(
                || actual.starts_with(prefix),
                |inside| actual.contains(inside),
            )
        })
}
