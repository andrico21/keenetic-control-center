//! URLs in text: the userinfo and the credential parameters of the query.
//!
//! A URL runs to the first white space or quoting character that is not part of the
//! [`PLACEHOLDER`] marker, so the marker this module writes never ends the URL it sits in and a
//! second pass finds the same URLs and the same parameters: replacing is idempotent.

use crate::anonymize::{PLACEHOLDER, secret_key};

/// What ends a URL besides white space: the characters that quote or enclose one.
const URL_ENDS: [char; 6] = ['"', '\'', '<', '>', '\\', '`'];

/// The byte length of the URL at the start of `text`.
fn url_len(text: &str) -> usize {
    let mut length = 0_usize;
    while let Some(rest) = text.get(length..) {
        if rest.starts_with(PLACEHOLDER) {
            length = length.saturating_add(PLACEHOLDER.len());
            continue;
        }
        match rest.chars().next() {
            Some(next) if !next.is_whitespace() && !URL_ENDS.contains(&next) => {
                length = length.saturating_add(next.len_utf8());
            }
            Some(_) | None => break,
        }
    }
    length
}

/// Whether `value` is a template placeholder: `{name}`, `${name}`, `$name` or `{{name}}`.
///
/// A service lists what a client fills in that way. The name of a braced form is made of
/// letters, digits, `_`, `-` and `.`; a bare `$name` has letters, digits and `_` and does
/// not start with a digit.
fn is_placeholder(value: &str) -> bool {
    let name = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '-' | '.'))
    };
    let braced = |text: &str| {
        let inner = text
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'));
        inner.is_some_and(|rest| {
            name(rest)
                || rest
                    .strip_prefix('{')
                    .and_then(|deeper| deeper.strip_suffix('}'))
                    .is_some_and(name)
        })
    };
    let bare = |text: &str| {
        text.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
            && text
                .chars()
                .all(|next| next.is_ascii_alphanumeric() || next == '_')
    };
    braced(value)
        || value
            .strip_prefix('$')
            .is_some_and(|rest| braced(rest) || bare(rest))
}

/// `text` with the userinfo and the credential query values of every URL replaced.
pub(super) fn redact(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("://") {
        output.push_str(before);
        output.push_str("://");
        let (url, tail) = after
            .split_at_checked(url_len(after))
            .unwrap_or((after, ""));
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
/// parameter of its query replaced, except a value that is empty, already the marker or a
/// template placeholder.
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
            Some((name, value))
                if secret_key(name)
                    && !value.is_empty()
                    && value != PLACEHOLDER
                    && !is_placeholder(value) =>
            {
                format!("{name}={PLACEHOLDER}")
            }
            Some(_) | None => parameter.to_owned(),
        })
        .collect();
    format!("{path}?{}{fragment}", parameters.join("&"))
}
