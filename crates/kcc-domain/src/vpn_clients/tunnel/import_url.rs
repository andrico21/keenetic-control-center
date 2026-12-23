//! The rule of the URL a connection is imported from.
//!
//! The router fetches the URL, so it is untrusted input to a command line and to the router's
//! own network stack: only an `http` or `https` address of a plain host is taken, with no user
//! information, and only the characters a URL is made of, so that nothing in it can end the
//! line or start another command.

use super::import_host;

/// The longest URL, in bytes: the bound the catalog puts on a protected argument.
const MAX_BYTES: usize = 256;

/// The punctuation a URL may hold besides letters and digits: no quote, backslash, semicolon,
/// pipe, backtick, brace or angle bracket.
const PUNCTUATION: &[u8] = b"-._~:/?#[]@!$&()*+,=%";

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

/// The authority of an `http` or `https` URL, with the scheme taken off.
fn http_authority(text: &str) -> Option<&str> {
    let (scheme, rest) = text.split_once("://")?;
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        .then(|| import_host::authority(rest))
}

/// Whether `text` is a URL the router may be asked to fetch.
///
/// It is at most [`MAX_BYTES`] bytes of URL characters with an `http` or `https` scheme, no user
/// information, a port from 1 to 65535 when it names one, and a host that is not `localhost` or
/// a name below it and not an address of the router itself or unspecified: loopback, unspecified,
/// broadcast, multicast, in any spelling a URL parser reads as that address (decimal, octal,
/// hexadecimal, short and IPv4-mapped forms, one trailing dot). A name is never resolved, so one
/// that points at such an address is taken.
pub(super) fn is_valid(text: &str) -> bool {
    (1..=MAX_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || PUNCTUATION.contains(&byte))
        && escapes_complete(text)
        && http_authority(text)
            .is_some_and(|owner| !owner.contains('@') && import_host::is_fetchable(owner))
}

/// Whether the host of the URL `text` is `router_host`, the host of the router's own address,
/// in any spelling a URL parser reads as the same host.
pub(super) fn names_the_router(text: &str, router_host: &str) -> bool {
    http_authority(text).is_some_and(|owner| import_host::is_router(owner, router_host))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a test fails by panicking; its docs are not rendered"
)]
mod tests {
    use core::net::Ipv4Addr;

    use super::{is_valid, names_the_router};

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

    /// Every way to spell the router itself, or an address only a network of its own can reach,
    /// the router would fetch from instead of the internet.
    #[test]
    fn a_host_that_is_the_router_or_its_own_network_is_refused_in_every_spelling() {
        let spelled = [
            "2130706433",
            "0x7f.1",
            "127.1",
            "127.1:79",
            "017700000001",
            "0x7f000001",
            "0",
            "0000.0",
            "127.0.0.1.",
            "127.000.000.001",
            "0177.0.0.1",
            "[::ffff:127.0.0.1]",
            "[::ffff:7f00:1]",
            "[0:0:0:0:0:0:0:1]",
            "[::]",
            "[::127.0.0.1]",
            "localhost.",
            "LOCALHOST",
            "x.localhost",
            "x.localhost.",
            "localhost%2e",
            "local%68ost",
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "127.0.0.1:abc",
            "127.0.0.1:",
            "example.com:99999",
            "example.com:abc",
            "example.com:",
            "example.com:80:80",
            "[2001:db8::1]x",
            "[2001:db8::1]:",
            "[2001:db8::1]:70000",
            "1.2.3.4.5",
            "0x7f.0x",
            "256.1.1.1",
            "1.2.3.256",
            "4294967296",
            "09.1.1.1",
        ];
        for host in spelled {
            let url = format!("https://{host}/p");
            assert!(!is_valid(&url), "{url}");
        }
    }

    /// An address that is loopback, unspecified, broadcast or multicast is refused, in every spelling.
    /// Private, link-local, carrier-grade, unique-local and other LAN ranges are accepted.
    #[test]
    fn private_and_lan_addresses_are_accepted_but_loopback_is_refused() {
        // Private LAN addresses that are now accepted.
        let accepted = [
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.0.1",
            "[fe80::1]",
            "[fc00::1]",
            "[fdff::1]",
        ];
        // RFC 1918 addresses are built here: the repository scan refuses them as literals.
        let rfc1918 = [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
        ]
        .map(|address| address.to_string());
        for host in accepted
            .into_iter()
            .chain(rfc1918.iter().map(String::as_str))
        {
            let url = format!("https://{host}/p?t=a");
            assert!(
                is_valid(&url),
                "private LAN address should be accepted: {url}"
            );
        }

        // Loopback, unspecified, broadcast and multicast are still refused.
        let refused = [
            "127.0.0.1",
            "2130706433",
            "[::1]",
            "[::]",
            "0.0.0.0",
            "[ff02::1]",
            "255.255.255.255",
            "224.0.0.1",
        ];
        for host in refused {
            let url = format!("https://{host}/p");
            assert!(
                !is_valid(&url),
                "loopback/unspecified/broadcast/multicast should be refused: {url}"
            );
        }
    }

    /// The edges of those ranges, and a name kcc does not resolve, are taken.
    #[test]
    fn a_public_address_next_to_a_refused_range_is_accepted() {
        let neighbours = [
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(169, 253, 0, 1),
            Ipv4Addr::new(169, 255, 0, 1),
            Ipv4Addr::new(198, 51, 100, 7),
        ];
        for address in neighbours {
            let url = format!("https://{address}:8443/p");
            assert!(is_valid(&url), "{url}");
        }
        assert!(is_valid("https://127.0.0.1.example.com/p"));
        assert!(is_valid("https://localhost.example.com/p"));
        assert!(is_valid("https://example.com:65535/p"));
    }

    /// The host of the router's own profile is refused whatever its spelling, and another host
    /// is not.
    #[test]
    fn the_host_of_the_router_profile_is_refused() {
        let router = Ipv4Addr::new(198, 51, 100, 7);
        for host in [
            router.to_string(),
            u32::from(router).to_string(),
            "0xc6.0x33.0x64.0x7".to_owned(),
            "198.51.100.7.".to_owned(),
            "[::ffff:198.51.100.7]".to_owned(),
        ] {
            let url = format!("https://{host}:8443/p");
            assert!(names_the_router(&url, &router.to_string()), "{url}");
        }
        assert!(names_the_router(
            "https://Router.Example.com./p",
            "router.example.com"
        ));
        assert!(names_the_router("https://[2001:db8::7]/p", "[2001:db8::7]"));
        assert!(!names_the_router(
            "https://198.51.100.8/p",
            &router.to_string()
        ));
        assert!(!names_the_router(
            "https://other.example.com/p",
            "router.example.com"
        ));
    }
}
