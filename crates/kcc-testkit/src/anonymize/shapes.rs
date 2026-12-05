//! Value shapes that are secrets under any member name and in free text.
//!
//! [`redact`] replaces, with [`PLACEHOLDER`]:
//!
//! - a PEM block, from `-----BEGIN` to its `-----END ...-----` line (or to the end of the
//!   text when there is none);
//! - the userinfo of a URL (`scheme://user:pass@host`: everything before the last `@` of the
//!   authority) and the value of a URL query parameter whose name is a credential
//!   (`?token=..`, `&password=..`);
//! - an `ns3` payload and a WireGuard-key-shaped string;
//! - a token: a run of Base64 characters of 32 or more that holds a letter and a digit, which
//!   covers Base64 of any 24 or more bytes and hexadecimal digests and keys of 128 bits or
//!   more. The router's own row and file ids (see [`super::names::is_published_id`]) are the one
//!   place a token is kept.
//!
//! Redacting is idempotent: text that [`redact`] leaves unchanged holds none of these, which
//! is how the capture self-check finds a survivor.

use super::{PLACEHOLDER, is_wireguard_key_shape, secret_key};

/// Fewest characters, padding included, of a run that is a token.
const MIN_TOKEN_CHARS: usize = 32;

/// Most `=` padding characters of a Base64 run.
const MAX_PADDING: usize = 2;

/// What ends a URL: white space and the characters that quote or enclose one.
const URL_ENDS: [char; 6] = ['"', '\'', '<', '>', '\\', '`'];

/// Whether the token shape applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tokens {
    /// A token-shaped run is replaced.
    Redact,
    /// A token-shaped run is kept (the router's published ids).
    Keep,
}

/// `text` with every secret shape replaced.
pub(crate) fn redact(text: &str, tokens: Tokens) -> String {
    let shaped = payloads(&urls(&pem_blocks(text)));
    match tokens {
        Tokens::Redact => token_runs(&shaped),
        Tokens::Keep => shaped,
    }
}

/// Whether `run` (Base64 characters then its padding) is a token.
pub(crate) fn is_token_shape(run: &str) -> bool {
    let core = run.trim_end_matches('=');
    run.len() >= MIN_TOKEN_CHARS
        && run.len().saturating_sub(core.len()) <= MAX_PADDING
        && core.chars().all(is_base64_core)
        && core.chars().any(|character| character.is_ascii_digit())
        && core
            .chars()
            .any(|character| character.is_ascii_alphabetic())
}

/// A character of the Base64 alphabet other than the padding.
const fn is_base64_core(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '+' | '/')
}

/// The byte ranges of `text` that are Base64 runs: alphabet characters then their `=`
/// padding.
fn base64_runs(text: &str) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut start: Option<usize> = None;
    let mut padded = false;
    for (index, character) in text.char_indices() {
        if is_base64_core(character) {
            if padded && let Some(from) = start.replace(index) {
                runs.push((from, index));
            }
            padded = false;
            let _: &mut usize = start.get_or_insert(index);
        } else if character == '=' && start.is_some() {
            padded = true;
        } else {
            if let Some(from) = start.take() {
                runs.push((from, index));
            }
            padded = false;
        }
    }
    if let Some(from) = start {
        runs.push((from, text.len()));
    }
    runs
}

/// `text` with every token-shaped Base64 run replaced.
fn token_runs(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut copied = 0_usize;
    for (from, to) in base64_runs(text) {
        if text.get(from..to).is_some_and(is_token_shape) {
            output.push_str(text.get(copied..from).unwrap_or_default());
            output.push_str(PLACEHOLDER);
            copied = to;
        }
    }
    output.push_str(text.get(copied..).unwrap_or_default());
    output
}

/// Replaces `ns3` payloads and WireGuard-key-shaped strings.
fn payloads(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut run_start: Option<usize> = None;
    for (index, character) in text.char_indices().chain([(text.len(), ' ')]) {
        let in_run = index < text.len() && (is_base64_core(character) || character == '=');
        match (run_start, in_run) {
            (None, true) => run_start = Some(index),
            (Some(start), false) => {
                let run = text.get(start..index).unwrap_or_default();
                let after_ns3 = output.ends_with("ns3 ") || output.ends_with("ns3 \"");
                if after_ns3 || is_wireguard_key_shape(run) {
                    output.push_str(PLACEHOLDER);
                } else {
                    output.push_str(run);
                }
                run_start = None;
                if index < text.len() {
                    output.push(character);
                }
            }
            (None, false) => {
                if index < text.len() {
                    output.push(character);
                }
            }
            (Some(_), true) => {}
        }
    }
    output
}

/// `text` with every PEM block replaced.
fn pem_blocks(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, block)) = rest.split_once("-----BEGIN") {
        output.push_str(before);
        output.push_str(PLACEHOLDER);
        rest = block
            .split_once("-----END")
            .and_then(|(_, closing)| closing.split_once("-----"))
            .map_or("", |(_, after)| after);
    }
    output.push_str(rest);
    output
}

/// `text` with the userinfo and the credential query values of every URL replaced.
fn urls(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("://") {
        output.push_str(before);
        output.push_str("://");
        let end = after
            .find(|character: char| character.is_whitespace() || URL_ENDS.contains(&character))
            .unwrap_or(after.len());
        let (url, tail) = after.split_at_checked(end).unwrap_or((after, ""));
        let (authority, remainder) = url
            .split_at_checked(url.find(['/', '?', '#']).unwrap_or(url.len()))
            .unwrap_or((url, ""));
        match authority.rsplit_once('@') {
            Some((_userinfo, host)) => {
                output.push_str(PLACEHOLDER);
                output.push('@');
                output.push_str(host);
            }
            None => output.push_str(authority),
        }
        output.push_str(&query_secrets(remainder));
        rest = tail;
    }
    output.push_str(rest);
    output
}

/// The path, query and fragment `remainder` of a URL with the value of every credential
/// parameter of its query replaced.
fn query_secrets(remainder: &str) -> String {
    let Some((path, rest)) = remainder.split_once('?') else {
        return remainder.to_owned();
    };
    let (query, fragment) = rest
        .split_once('#')
        .map_or((rest, String::new()), |(query, fragment)| {
            (query, format!("#{fragment}"))
        });
    let parameters: Vec<String> = query
        .split('&')
        .map(|parameter| match parameter.split_once('=') {
            Some((name, _value)) if secret_key(name) => format!("{name}={PLACEHOLDER}"),
            Some(_) | None => parameter.to_owned(),
        })
        .collect();
    format!("{path}?{}{fragment}", parameters.join("&"))
}

#[cfg(test)]
mod tests {
    //! The token shape and the Base64 runs; planted tokens are built at run time.

    use super::{base64_runs, is_token_shape};

    /// `core` followed by `padding` `=` characters.
    fn padded(core: &str, padding: usize) -> String {
        format!("{core}{}", "=".repeat(padding))
    }

    /// A run is a token from 32 characters, with a letter and a digit, padding counted.
    ///
    /// # Panics
    ///
    /// Panics when a boundary is misjudged.
    #[test]
    fn a_token_is_32_characters_with_a_letter_and_a_digit() {
        let long = format!("Zq7{}", "k".repeat(29));
        let short = format!("Zq7{}", "k".repeat(28));
        let thirty = format!("Zq7{}", "k".repeat(27));
        assert!(is_token_shape(&long), "32 characters");
        assert!(is_token_shape(&padded(&thirty, 2)), "padding counts");
        assert!(!is_token_shape(&short), "31 characters");
        assert!(!is_token_shape(&"k".repeat(40)), "no digit");
        assert!(!is_token_shape(&"7".repeat(40)), "no letter");
        assert!(!is_token_shape(&padded(&long, 3)), "padding over two");
        assert!(
            is_token_shape(&format!("a1/+{}", "Q".repeat(30))),
            "slash and plus"
        );
        assert!(
            !is_token_shape(&format!("a1-{}", "Q".repeat(30))),
            "a hyphen"
        );
    }

    /// The runs end where the padding ends, and a run never spans a character outside the
    /// alphabet.
    ///
    /// # Panics
    ///
    /// Panics when a run is cut in the wrong place.
    #[test]
    fn runs_are_alphabet_characters_with_their_padding() {
        let text = "key=abc12==next.ab/c+d= e";
        let found: Vec<&str> = base64_runs(text)
            .into_iter()
            .filter_map(|(from, to)| text.get(from..to))
            .collect();
        assert_eq!(found, ["key=", "abc12==", "next", "ab/c+d=", "e"]);
    }
}
