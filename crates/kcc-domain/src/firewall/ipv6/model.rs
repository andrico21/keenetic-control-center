//! Typed IPv6 access-list rules, parsed once at the boundary and rendered as the CLI words
//! of `ipv6 access-list <name> permit|deny ...`.
//!
//! The words after the list's name are: the decision, the protocol, the source (`any`,
//! `host <address>` or a prefix) with an optional `port eq <port>` or `port range <first>
//! <last>` for TCP and UDP, then the destination in the same form. A router's stored line
//! reads back into the same value, so a rule is told apart from its neighbours by its whole
//! identity. A stored rule in a form this module does not model (a `lt` or `gt` port
//! operator, an ICMP message, a numbered protocol) has no [`Rule`]; it keeps only its words.

use alloc::string::ToString as _;
use core::{fmt, net::Ipv6Addr};

use kcc_catalog::ValidationIssue;

use crate::{DomainError, Result, firewall::model::Action};

/// The refusal of the member `field`, before anything is sent.
fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// One side of a rule: everything, one host or a prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Endpoint {
    /// Any address.
    Any,
    /// One host address.
    Host(Ipv6Addr),
    /// A network prefix whose host bits are zero, with its length of 1 to 127 bits.
    Prefix(Ipv6Addr, u8),
}

impl Endpoint {
    /// Parses `text` as `any`, an IPv6 address or `address/length`; `field` names the member
    /// in a refusal.
    ///
    /// A prefix of 128 bits is the host; a prefix with host bits set, a length of 0 and any
    /// other text are refused.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming `field` when `text` is none of these.
    #[inline]
    pub fn parse(field: &str, text: &str) -> Result<Self> {
        if text.eq_ignore_ascii_case("any") {
            return Ok(Self::Any);
        }
        let Some((address, length)) = text.split_once('/') else {
            return text
                .parse()
                .map(Self::Host)
                .map_err(|_error| invalid(field));
        };
        let network: Ipv6Addr = address.parse().map_err(|_error| invalid(field))?;
        let bits: u8 = length.parse().map_err(|_error| invalid(field))?;
        match bits {
            128 => Ok(Self::Host(network)),
            1..=127 => {
                let mask = u128::MAX << u32::from(128_u8.saturating_sub(bits));
                if u128::from(network) & !mask == 0 {
                    Ok(Self::Prefix(network, bits))
                } else {
                    Err(invalid(field))
                }
            }
            0 | 129..=u8::MAX => Err(invalid(field)),
        }
    }

    /// The words of this side as the router prints them.
    fn words(self) -> Vec<String> {
        match self {
            Self::Any => vec!["any".to_owned()],
            Self::Host(address) => vec!["host".to_owned(), address.to_string()],
            Self::Prefix(address, length) => vec![format!("{address}/{length}")],
        }
    }

    /// Reads one side from the front of `words`; the rest follows.
    fn read(words: &[String]) -> Option<(Self, &[String])> {
        match words {
            [any, rest @ ..] if any == "any" => Some((Self::Any, rest)),
            [host, address, rest @ ..] if host == "host" => {
                Some((Self::Host(address.parse().ok()?), rest))
            }
            [text, rest @ ..] => Some((Self::parse("", text).ok()?, rest)),
            [] => None,
        }
    }
}

impl fmt::Display for Endpoint {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words().join(" "))
    }
}

/// The protocol a rule matches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Protocol {
    /// TCP: may carry ports.
    Tcp,
    /// UDP: may carry ports.
    Udp,
    /// `ICMPv6`, without a message type.
    Icmp,
    /// Any IPv6 packet.
    Ipv6,
    /// Encapsulating Security Payload.
    Esp,
    /// Authentication Header.
    Ahp,
    /// Payload Compression Protocol.
    Pcp,
    /// SCTP.
    Sctp,
}

impl Protocol {
    /// Every protocol, in the order the CLI documents them.
    const ALL: [Self; 8] = [
        Self::Tcp,
        Self::Udp,
        Self::Icmp,
        Self::Ipv6,
        Self::Esp,
        Self::Ahp,
        Self::Pcp,
        Self::Sctp,
    ];

    /// The CLI keyword.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Ipv6 => "ipv6",
            Self::Esp => "esp",
            Self::Ahp => "ahp",
            Self::Pcp => "pcp",
            Self::Sctp => "sctp",
        }
    }

    /// The protocol whose keyword is `word`, in any case.
    #[inline]
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.name().eq_ignore_ascii_case(word))
    }

    /// Whether a rule of this protocol may match ports.
    const fn ported(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

/// The ports one side of a TCP or UDP rule matches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Ports {
    /// Every port.
    Any,
    /// One port.
    One(u16),
    /// An inclusive range, first below last.
    Range(u16, u16),
}

impl Ports {
    /// One port, or a range when `last` is given; `field` names the member in a refusal.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming `field` for port 0, or a range whose end
    /// is not above its start.
    #[inline]
    pub fn new(field: &str, first: u16, last: Option<u16>) -> Result<Self> {
        match (first, last) {
            (0, _) => Err(invalid(field)),
            (port, None) => Ok(Self::One(port)),
            (start, Some(end)) if end > start => Ok(Self::Range(start, end)),
            (_, Some(_)) => Err(invalid(field)),
        }
    }

    /// The words after `port`, or none for every port.
    fn words(self) -> Vec<String> {
        match self {
            Self::Any => Vec::new(),
            Self::One(port) => vec!["port".to_owned(), "eq".to_owned(), port.to_string()],
            Self::Range(first, last) => vec![
                "port".to_owned(),
                "range".to_owned(),
                first.to_string(),
                last.to_string(),
            ],
        }
    }

    /// Reads the ports from the front of `words`; the rest follows.
    fn read(words: &[String]) -> Option<(Self, &[String])> {
        match words {
            [keyword, operator, number, rest @ ..] if keyword == "port" && operator == "eq" => {
                let one: u16 = number.parse().ok()?;
                (one > 0).then_some((Self::One(one), rest))
            }
            [keyword, operator, start, end, rest @ ..]
                if keyword == "port" && operator == "range" =>
            {
                let (low, high): (u16, u16) = (start.parse().ok()?, end.parse().ok()?);
                (low > 0 && high > low).then_some((Self::Range(low, high), rest))
            }
            [keyword, ..] if keyword == "port" => None,
            rest => Some((Self::Any, rest)),
        }
    }
}

/// One IPv6 access-list rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Rule {
    /// Permit or deny.
    pub action: Action,
    /// The matched protocol.
    pub protocol: Protocol,
    /// The source address side.
    pub source: Endpoint,
    /// The source ports; [`Ports::Any`] unless the protocol is TCP or UDP.
    pub source_ports: Ports,
    /// The destination address side.
    pub destination: Endpoint,
    /// The destination ports; [`Ports::Any`] unless the protocol is TCP or UDP.
    pub destination_ports: Ports,
}

impl Rule {
    /// Builds a rule.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming `source-port` or `destination-port` for a
    /// port match on a protocol other than TCP and UDP.
    #[inline]
    pub fn new(
        (action, protocol): (Action, Protocol),
        (source, source_ports): (Endpoint, Ports),
        (destination, destination_ports): (Endpoint, Ports),
    ) -> Result<Self> {
        if !protocol.ported() {
            if source_ports != Ports::Any {
                return Err(invalid("source-port"));
            }
            if destination_ports != Ports::Any {
                return Err(invalid("destination-port"));
            }
        }
        Ok(Self {
            action,
            protocol,
            source,
            source_ports,
            destination,
            destination_ports,
        })
    }

    /// The words after the list's name.
    #[inline]
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        let mut words = vec![
            self.action.name().to_owned(),
            self.protocol.name().to_owned(),
        ];
        words.extend(self.source.words());
        words.extend(self.source_ports.words());
        words.extend(self.destination.words());
        words.extend(self.destination_ports.words());
        words
    }

    /// The rule a router stores as `words` (the words after the list's name), when it is one
    /// this module models.
    #[inline]
    #[must_use]
    pub fn from_words(words: &[String]) -> Option<Self> {
        let [decision, name, tail @ ..] = words else {
            return None;
        };
        let action = match decision.as_str() {
            "permit" => Action::Permit,
            "deny" => Action::Deny,
            _ => return None,
        };
        let (source, after_source) = Endpoint::read(tail)?;
        let (source_ports, after_ports) = Ports::read(after_source)?;
        let (destination, after_destination) = Endpoint::read(after_ports)?;
        let (destination_ports, left) = Ports::read(after_destination)?;
        if !left.is_empty() {
            return None;
        }
        Self::new(
            (action, Protocol::named(name)?),
            (source, source_ports),
            (destination, destination_ports),
        )
        .ok()
    }
}
