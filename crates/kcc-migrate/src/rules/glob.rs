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

/// Matches one exact, wildcard, prefix-wildcard or containing-wildcard segment: a word
/// between two `*` matches any word that has it inside, whatever the letter case.
fn segment_matches(pattern: &str, actual: &str) -> bool {
    pattern == "*"
        || pattern == actual
        || pattern.strip_suffix('*').is_some_and(|prefix| {
            prefix.strip_prefix('*').map_or_else(
                || actual.starts_with(prefix),
                |inside| {
                    actual
                        .to_ascii_lowercase()
                        .contains(&inside.to_ascii_lowercase())
                },
            )
        })
}
