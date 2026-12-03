//! Typed NAT inputs and tolerant runtime rows.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Transport protocol accepted by a static forwarding rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Protocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
    /// Both TCP and UDP.
    TcpUdp,
    /// Internet Control Message Protocol.
    Icmp,
    /// Generic Routing Encapsulation.
    Gre,
    /// IP-in-IP.
    IpIp,
}

impl Protocol {
    /// Returns the catalog keyword.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpUdp => "tcpudp",
            Self::Icmp => "icmp",
            Self::Gre => "gre",
            Self::IpIp => "ipip",
        }
    }
}

/// Destination selected by a static forwarding rule.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ForwardTarget {
    /// Internal IP address.
    Address(String),
    /// Registered host MAC address.
    Host(String),
    /// Another interface of the router.
    Interface(String),
}

/// One `ip static` forwarding rule.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct PortForward {
    /// Optional transport protocol.
    pub protocol: Option<Protocol>,
    /// Incoming interface; empty when `network` names the incoming side.
    pub interface: String,
    /// Incoming network, as an address and its mask, instead of an interface.
    pub network: Option<(String, String)>,
    /// First external port.
    pub port: Option<u16>,
    /// Last external port for a range.
    pub end_port: Option<u16>,
    /// Forwarding destination.
    pub target: ForwardTarget,
    /// Optional translated port.
    pub to_port: Option<u16>,
}

impl PortForward {
    /// Creates a single-port address forwarding rule.
    #[inline]
    #[must_use]
    pub fn to_address(protocol: Protocol, interface: &str, port: u16, address: &str) -> Self {
        Self {
            protocol: Some(protocol),
            interface: interface.to_owned(),
            network: None,
            port: Some(port),
            end_port: None,
            target: ForwardTarget::Address(address.to_owned()),
            to_port: None,
        }
    }

    /// Sets the translated destination port.
    #[inline]
    #[must_use]
    pub const fn with_to_port(mut self, port: u16) -> Self {
        self.to_port = Some(port);
        self
    }
}

/// One configured row of `show rc ip static` or `show rc ip nat` (or `show sc`).
///
/// A 5.1.10 router names the members of a row: a forwarding rule has `protocol`, `interface`
/// (or `address` and `mask`), `port`, `to-host` (or `to-address`, `to-interface`), `to-port`,
/// `comment` and `index`, and a flag row such as `ip nat sstp` is one member set to `true`.
/// An older answer gives the words of the line as `command`. Both read, and
/// [`ConfiguredRule::words`] gives the words of the line either way. A row with none of
/// these members is refused, with no router value in the error.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ConfiguredRule {
    /// Command tokens after the command path, when the router gives the line as words.
    pub command: Vec<String>,
    /// The interface: the incoming one of a forwarding rule, or the NAT-enabled one.
    pub interface: Option<String>,
    /// Transport protocol keyword.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Incoming network address, with `mask`, instead of an interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Mask of `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask: Option<String>,
    /// First external port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Last external port of a range.
    #[serde(rename = "end-port", skip_serializing_if = "Option::is_none")]
    pub end_port: Option<u16>,
    /// Target address.
    #[serde(rename = "to-address", skip_serializing_if = "Option::is_none")]
    pub to_address: Option<String>,
    /// Target host, by MAC address.
    #[serde(rename = "to-host", skip_serializing_if = "Option::is_none")]
    pub to_host: Option<String>,
    /// Target interface.
    #[serde(rename = "to-interface", skip_serializing_if = "Option::is_none")]
    pub to_interface: Option<String>,
    /// Port on the target.
    #[serde(rename = "to-port", skip_serializing_if = "Option::is_none")]
    pub to_port: Option<u16>,
    /// The router's note on the rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Whether the rule is switched off (`ip static` rows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable: Option<bool>,
    /// The `ip nat sstp` flag: address translation for SSTP clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sstp: Option<bool>,
    /// The router's opaque id of the row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
}

impl ConfiguredRule {
    /// The words of the row's line after its command path, in the router's order.
    ///
    /// They are the protocol, the incoming interface (or address and mask), the port (or `port
    /// through end`), the target and the port there. A row given as `command` words returns
    /// them.
    #[inline]
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        if !self.command.is_empty() {
            return self.command.clone();
        }
        let mut words: Vec<String> = self.protocol.iter().cloned().collect();
        match (&self.interface, &self.address, &self.mask) {
            (Some(interface), _, _) => words.push(interface.clone()),
            (None, Some(address), Some(mask)) => words.extend([address.clone(), mask.clone()]),
            (None, _, _) => {}
        }
        if let Some(port) = self.port {
            words.push(port.to_string());
        }
        if let Some(end) = self.end_port {
            words.extend(["through".to_owned(), end.to_string()]);
        }
        words.extend(
            [&self.to_address, &self.to_host, &self.to_interface]
                .into_iter()
                .flatten()
                .cloned(),
        );
        words.extend(self.to_port.map(|port| port.to_string()));
        if self.sstp == Some(true) {
            words.push("sstp".to_owned());
        }
        words
    }
}

/// One runtime NAT session row.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct NatSession {
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}

/// One page of the router's NAT sessions, cut by kcc from the whole table.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct NatPage {
    /// Zero-based row offset.
    pub offset: usize,
    /// The rows of the page.
    pub rows: Vec<NatSession>,
    /// Number of rows the router reported in all.
    pub total: usize,
}
