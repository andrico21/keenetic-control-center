//! The host of the URL a connection is imported from, read the way a router's own URL parser
//! reads it.
//!
//! The router fetches the URL from its own network, so a host that is the router itself or an
//! address only its own network reaches would make it fetch from there. kcc does not resolve
//! names: a name that resolves to such an address (a public wildcard DNS name, say) is not
//! recognized.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A host as the router would read it.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Host {
    /// An IP address, IPv4-mapped IPv6 addresses already folded to IPv4.
    Address(IpAddr),
    /// A name in lower case, without a trailing dot.
    Name(String),
}

/// What follows the scheme of a URL, up to the end of its authority.
pub(super) fn authority(rest: &str) -> &str {
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// The host and the port text of an authority holding no user information.
fn split(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (inside, after) = bracketed.split_once(']')?;
        return match after {
            "" => Some((inside, None)),
            _ => after.strip_prefix(':').map(|port| (inside, Some(port))),
        };
    }
    Some(
        authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port))),
    )
}

/// Whether `port` is a port number, 1 to 65535.
fn port_is_valid(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number != 0)
}

/// One part of a dotted IPv4 address: decimal, octal with a leading `0`, or hexadecimal with `0x`.
fn number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
    let octal = part.strip_prefix('0').filter(|rest| !rest.is_empty());
    let (digits, radix) = hex.map_or_else(
        || octal.map_or((part, 10), |rest| (rest, 8)),
        |rest| (rest, 16),
    );
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

/// Whether the last label of a host is a number, which makes the whole host an IPv4 address.
fn ends_in_number(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    (!last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit()))
        || hex.is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// An IPv4 address in any of the forms a URL parser takes: one to four numbers, the last of which
/// fills the bytes the others leave.
fn ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts = host.split('.').map(number).collect::<Option<Vec<_>>>()?;
    let (last, leading) = parts.split_last()?;
    if leading.len() > 3 || leading.iter().any(|value| *value > 255) {
        return None;
    }
    let room = 256_u64.checked_pow(u32::try_from(4_usize.checked_sub(leading.len())?).ok()?)?;
    if *last >= room {
        return None;
    }
    let mut address = *last;
    for (index, value) in leading.iter().enumerate() {
        let shift = u32::try_from(3_usize.checked_sub(index)?.checked_mul(8)?).ok()?;
        address = address.checked_add(value.checked_shl(shift)?)?;
    }
    u32::try_from(address).ok().map(Ipv4Addr::from)
}

/// Whether the router's network is the one that reaches `address`, an IPv4-mapped IPv6 address
/// already read as the IPv4 address it holds.
fn is_internal(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_internal_v4(v4),
        IpAddr::V6(v6) => is_internal_v6(v6),
    }
}

/// Whether `address` is this host, a private, link-local, carrier-grade or special-use address.
fn is_internal_v4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    first == 0
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_multicast()
        || (first == 100 && (64..128).contains(&second))
}

/// Whether `address` is link-local, unique-local, multicast, or one of the `::/96` addresses
/// (unspecified, loopback and the deprecated IPv4-compatible forms), or a NAT64 address whose
/// IPv4 part is internal.
fn is_internal_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let [first, second, third, fourth, fifth, sixth, ..] = segments;
    let prefix = [first, second, third, fourth, fifth, sixth];
    address.is_multicast()
        || first & 0xffc0 == 0xfe80
        || first & 0xfe00 == 0xfc00
        || prefix == [0; 6]
        || (prefix == [0x64, 0xff9b, 0, 0, 0, 0] && is_internal_v4(embedded_v4(&segments)))
}

/// The IPv4 address in the last two groups of an IPv6 address.
const fn embedded_v4(segments: &[u16; 8]) -> Ipv4Addr {
    let [.., high, low] = *segments;
    let [first, second] = high.to_be_bytes();
    let [third, fourth] = low.to_be_bytes();
    Ipv4Addr::new(first, second, third, fourth)
}

/// The host of `authority`, or `None` when its host or port is not one the router would take.
fn parse(authority: &str) -> Option<Host> {
    let (host, port) = split(authority)?;
    if port.is_some_and(|text| !port_is_valid(text)) {
        return None;
    }
    if authority.starts_with('[') {
        return host
            .parse::<Ipv6Addr>()
            .ok()
            .map(|v6| Host::Address(v6.to_canonical()));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.split('.').any(str::is_empty) || name.contains('%') {
        return None;
    }
    if ends_in_number(name) {
        return ipv4(name).map(|v4| Host::Address(IpAddr::V4(v4)));
    }
    let lower = name.to_ascii_lowercase();
    Some(Host::Name(lower))
}

/// Whether the authority is a host the router may be asked to fetch from: well formed, not a
/// local name, and not an address of the router's own network.
pub(super) fn is_fetchable(authority: &str) -> bool {
    match parse(authority) {
        Some(Host::Address(address)) => !is_internal(address),
        Some(Host::Name(name)) => name != "localhost" && !name.ends_with(".localhost"),
        None => false,
    }
}

/// Whether `authority` names the same host as `router_host`, the host of the router's own URL.
pub(super) fn is_router(authority: &str, router_host: &str) -> bool {
    let bare = router_host.trim_start_matches('[').trim_end_matches(']');
    let router = if bare.contains(':') {
        parse(&format!("[{bare}]"))
    } else {
        parse(bare)
    };
    router.is_some() && parse(authority) == router
}
