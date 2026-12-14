//! A pinhole as a typed value, and the words of its `ipv6 static` line.

use alloc::string::ToString as _;

use kcc_catalog::ValidationIssue;
use kcc_rci::Mac;
use serde::Serialize;

use crate::{DomainError, Result};

/// The refusal of the member `field`, before anything is sent.
fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// The protocol a pinhole opens.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP.
    TcpUdp,
    /// `ICMPv6`.
    Icmp6,
}

impl Protocol {
    /// Every protocol.
    const ALL: [Self; 4] = [Self::Tcp, Self::Udp, Self::TcpUdp, Self::Icmp6];

    /// The CLI keyword.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpUdp => "tcpudp",
            Self::Icmp6 => "icmp6",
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

    /// Whether a pinhole of this protocol may name ports.
    const fn ported(self) -> bool {
        !matches!(self, Self::Icmp6)
    }
}

/// One IPv6 pinhole.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Pinhole {
    /// The protocol; every protocol when absent.
    pub protocol: Option<Protocol>,
    /// The interface the traffic arrives on, as the router lists it; any when absent.
    pub interface: Option<String>,
    /// The MAC address of the host, in lower case.
    pub mac: String,
    /// The first port, or the only one.
    pub port: Option<u16>,
    /// The last port of a range.
    pub end_port: Option<u16>,
}

impl Pinhole {
    /// A pinhole to the host with the MAC address `mac`, for every protocol and port.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming `mac` when `mac` is not six colon-separated
    /// hexadecimal octets.
    #[inline]
    pub fn new(mac: &str) -> Result<Self> {
        let _octets = mac
            .parse::<Mac>()
            .map_err(|_error| invalid("mac"))?
            .octets();
        Ok(Self {
            protocol: None,
            interface: None,
            mac: mac.to_ascii_lowercase(),
            port: None,
            end_port: None,
        })
    }

    /// The pinhole for `protocol` only.
    #[inline]
    #[must_use]
    pub const fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// The pinhole for traffic arriving on `interface`.
    #[inline]
    #[must_use]
    pub fn on_interface(mut self, interface: &str) -> Self {
        self.interface = Some(interface.to_owned());
        self
    }

    /// The pinhole for one port, or the range `first` to `last` when `last` is given.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming `port` for port 0, a protocol that takes no
    /// port (none named, or `ICMPv6`), or a range whose end is not above its start.
    #[inline]
    pub fn with_ports(mut self, first: u16, last: Option<u16>) -> Result<Self> {
        if first == 0 || !self.protocol.is_some_and(Protocol::ported) {
            return Err(invalid("port"));
        }
        if last.is_some_and(|end| end <= first) {
            return Err(invalid("end-port"));
        }
        self.port = Some(first);
        self.end_port = last;
        Ok(self)
    }

    /// The words after `ipv6 static`.
    #[inline]
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        let mut words: Vec<String> = self
            .protocol
            .iter()
            .map(|protocol| protocol.name().to_owned())
            .collect();
        words.extend(self.interface.iter().cloned());
        words.push(self.mac.clone());
        if let Some(port) = self.port {
            words.push(port.to_string());
            if let Some(end) = self.end_port {
                words.extend(["through".to_owned(), end.to_string()]);
            }
        }
        words
    }

    /// The pinhole a router stores as `words` (the words after `ipv6 static`), when it is one
    /// this module models.
    #[inline]
    #[must_use]
    pub fn from_words(words: &[String]) -> Option<Self> {
        let (protocol, after_protocol) = words
            .split_first()
            .and_then(|(first, tail)| Some((Some(Protocol::named(first)?), tail)))
            .unwrap_or((None, words));
        let (interface, after_interface) = match after_protocol {
            [name, mac, ..] if mac.parse::<Mac>().is_ok() && name.parse::<Mac>().is_err() => {
                (Some(name.clone()), after_protocol.get(1..)?)
            }
            _ => (None, after_protocol),
        };
        let (mac, ports) = after_interface.split_first()?;
        let mut found = Self::new(mac).ok()?;
        found.protocol = protocol;
        found.interface = interface;
        match ports {
            [] => Some(found),
            [port] => found.with_ports(port.parse().ok()?, None).ok(),
            [port, through, end] if through == "through" => found
                .with_ports(port.parse().ok()?, Some(end.parse().ok()?))
                .ok(),
            _ => None,
        }
    }
}
