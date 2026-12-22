//! The rule of the URL a connection is imported from.
//!
//! The router fetches the URL, so it is untrusted input to a command line and to the router's
//! own network stack: only an `http` or `https` address of a plain host is taken, with no user
//! information, and only the characters a URL is made of, so that nothing in it can end the
//! line or start another command.

use core::net::IpAddr;

/// The longest URL, in bytes: the bound the catalog puts on a protected argument.
const MAX_BYTES: usize = 256;

/// The punctuation a URL may hold besides letters and digits: no quote, backslash, semicolon,
/// pipe, backtick, brace or angle bracket.
const PUNCTUATION: &[u8] = b"-._~:/?#[]@!$&()*+,=%";

/// What follows the scheme of a URL, up to the end of its authority.
fn authority(rest: &str) -> &str {
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// The host of an authority, without its port and the brackets of an IPv6 address.
fn host(authority: &str) -> &str {
    authority.strip_prefix('[').map_or_else(
        || authority.split(':').next().unwrap_or(authority),
        |bracketed| bracketed.split(']').next().unwrap_or(bracketed),
    )
}

/// Whether every `%` of `text` starts a percent-escape of two hexadecimal digits.
fn escapes_complete(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().all(|(index, byte)| {
        *byte != b'%'
            || bytes
                .get(index.saturating_add(1)..index.saturating_add(3))
                .is_some_and(|pair| pair.len() == 2 && pair.iter().all(u8::is_ascii_hexdigit))
    })
}

/// Whether `text` is a URL the router may be asked to fetch.
///
/// It is at most [`MAX_BYTES`] bytes of URL characters with an `http` or `https` scheme, no user
/// information, and a host that is neither `localhost` nor a loopback or unspecified address.
pub(super) fn is_valid(text: &str) -> bool {
    if !(1..=MAX_BYTES).contains(&text.len())
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || PUNCTUATION.contains(&byte))
        || !escapes_complete(text)
    {
        return false;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    let owner = authority(rest);
    let name = host(owner);
    !owner.contains('@')
        && !name.is_empty()
        && !name.eq_ignore_ascii_case("localhost")
        && !name
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback() || address.is_unspecified())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a test fails by panicking; its docs are not rendered"
)]
mod tests {
    use super::is_valid;

    #[test]
    fn urls_the_router_may_fetch_are_accepted() {
        for url in [
            "https://example.com/profile.ovpn",
            "HTTP://example.com:8080/a?b=c#d",
            "https://[2001:db8::1]/x.conf",
            "https://198.51.100.7/p?t=a%2Fb",
        ] {
            assert!(is_valid(url), "{url}");
        }
    }

    #[test]
    fn urls_that_are_not_fetched_by_the_router_are_refused() {
        for url in [
            "",
            "example.com/profile",
            "ftp://example.com/profile",
            "file:///etc/passwd",
            "https://user@example.com/p",
            "https://user:word@example.com/p",
            "https:///p",
            "https://localhost/p",
            "https://LocalHost:8080/p",
            "https://127.0.0.1/p",
            "https://[::1]/p",
            "https://0.0.0.0/p",
            "https://example.com/p q",
            "https://example.com/p\nno interface Bridge0",
            "https://example.com/p;reboot",
            "https://example.com/p|x",
            "https://example.com/p\"x",
            "https://example.com/%zz",
            "https://example.com/%4",
        ] {
            assert!(!is_valid(url), "{url:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(250));
        assert!(!is_valid(&long));
        let longest = format!("https://example.com/{}", "a".repeat(236));
        assert!(is_valid(&longest));
    }
}
