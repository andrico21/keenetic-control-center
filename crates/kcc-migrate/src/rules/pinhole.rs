//! IPv6 pinholes (`ipv6 static`): the interface a line names must exist on the target.

/// The protocol keywords an `ipv6 static` line may begin with.
const PROTOCOLS: [&str; 4] = ["icmp6", "tcp", "tcpudp", "udp"];

/// The interface the words after `ipv6 static` name, when they name one.
///
/// The line is `[<protocol>] [<interface>] <mac> [<port> [through <end-port>]]`, and a word that
/// is not a MAC address (it has no colon) before the MAC address is the interface.
pub(super) fn interface<'words>(tail: &[&'words str]) -> Option<&'words str> {
    let rest = match tail.split_first() {
        Some((first, rest)) if PROTOCOLS.contains(first) => rest,
        Some(_) | None => tail,
    };
    match rest {
        [name, mac, ..] if mac.contains(':') && !name.contains(':') => Some(*name),
        _ => None,
    }
}
