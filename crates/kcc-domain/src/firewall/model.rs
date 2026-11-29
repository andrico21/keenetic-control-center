//! Typed firewall inputs and tolerant read models.

use alloc::collections::BTreeMap;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, Unexpected},
};
use serde_json::Value;

use crate::lenient;

/// Firewall decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Action {
    /// Accept matching traffic.
    Permit,
    /// Reject matching traffic.
    Deny,
}

impl Action {
    /// Returns the CLI and catalog suffix.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
        }
    }
}

/// Firewall protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP.
    Icmp,
    /// Encapsulating Security Payload.
    Esp,
    /// Generic Routing Encapsulation.
    Gre,
    /// IP-in-IP.
    IpIp,
    /// Any IP protocol.
    Ip,
}

impl Protocol {
    /// Returns the CLI keyword.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Esp => "esp",
            Self::Gre => "gre",
            Self::IpIp => "ipip",
            Self::Ip => "ip",
        }
    }

    /// The protocol whose CLI keyword is `word`.
    pub(crate) fn named(word: &str) -> Option<Self> {
        [
            Self::Tcp,
            Self::Udp,
            Self::Icmp,
            Self::Esp,
            Self::Gre,
            Self::IpIp,
            Self::Ip,
        ]
        .into_iter()
        .find(|protocol| protocol.name() == word)
    }
}

/// One IPv4 access-list rule.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Rule {
    /// Permit or deny decision.
    pub action: Action,
    /// Matched protocol.
    pub protocol: Protocol,
    /// Source address.
    pub source: String,
    /// Source network mask.
    pub source_mask: String,
    /// Destination address.
    pub destination: String,
    /// Destination network mask.
    pub destination_mask: String,
    /// Optional exact source port.
    pub source_port: Option<u16>,
    /// Optional source range end; requires `source_port` as the range start.
    pub source_end_port: Option<u16>,
    /// Optional exact destination port.
    pub destination_port: Option<u16>,
    /// Optional destination range end; requires `destination_port` as the range start.
    pub destination_end_port: Option<u16>,
}

impl Rule {
    /// Creates a rule without port constraints.
    #[inline]
    #[must_use]
    pub fn new(action: Action, protocol: Protocol, source: &str, destination: &str) -> Self {
        Self {
            action,
            protocol,
            source: source.to_owned(),
            source_mask: "255.255.255.255".to_owned(),
            destination: destination.to_owned(),
            destination_mask: "255.255.255.255".to_owned(),
            source_port: None,
            source_end_port: None,
            destination_port: None,
            destination_end_port: None,
        }
    }

    /// Constrains the source port.
    #[inline]
    #[must_use]
    pub const fn with_source_port(mut self, port: u16) -> Self {
        self.source_port = Some(port);
        self.source_end_port = None;
        self
    }

    /// Constrains the source port to an inclusive range.
    #[inline]
    #[must_use]
    pub const fn with_source_port_range(mut self, start: u16, end: u16) -> Self {
        self.source_port = Some(start);
        self.source_end_port = Some(end);
        self
    }

    /// Constrains the destination port.
    #[inline]
    #[must_use]
    pub const fn with_destination_port(mut self, port: u16) -> Self {
        self.destination_port = Some(port);
        self.destination_end_port = None;
        self
    }

    /// Constrains the destination port to an inclusive range.
    #[inline]
    #[must_use]
    pub const fn with_destination_port_range(mut self, start: u16, end: u16) -> Self {
        self.destination_port = Some(start);
        self.destination_end_port = Some(end);
        self
    }
}

/// Full identity of one configured access-list rule.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ConfiguredRule {
    /// Permit/deny rule fields.
    pub rule: Rule,
    /// Position in the access list, counted from zero.
    pub index: usize,
    /// Whether the rule is disabled.
    pub disabled: bool,
    /// Optional schedule attached to the rule.
    pub schedule: Option<String>,
    /// Optional human-readable description.
    pub description: Option<String>,
}

impl ConfiguredRule {
    /// Creates a configured rule without properties.
    #[inline]
    #[must_use]
    pub const fn new(rule: Rule, index: usize) -> Self {
        Self {
            rule,
            index,
            disabled: false,
            schedule: None,
            description: None,
        }
    }

    /// Sets the configured state and optional metadata.
    #[inline]
    #[must_use]
    pub fn with_properties(
        mut self,
        disabled: bool,
        schedule: Option<&str>,
        description: Option<&str>,
    ) -> Self {
        self.disabled = disabled;
        self.schedule = schedule.map(str::to_owned);
        self.description = description.map(str::to_owned);
        self
    }
}

/// Access-list binding direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Direction {
    /// Inbound traffic.
    In,
    /// Outbound traffic.
    Out,
}

impl Direction {
    /// Returns the catalog keyword.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

/// One UPnP-created redirect.
///
/// KN-1811 on 5.1.10 names the ports and the address `port` (a number), `to-port` (decimal
/// text) and `to-address`; kcc's own names read too, and kcc writes only its own.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct UpnpRedirect {
    /// Transport protocol.
    pub protocol: Option<String>,
    /// Public port.
    #[serde(rename = "external-port", alias = "port", deserialize_with = "port")]
    pub external_port: Option<u16>,
    /// Internal destination address.
    #[serde(rename = "internal-address", alias = "to-address")]
    pub internal_address: Option<String>,
    /// Internal destination port.
    #[serde(rename = "internal-port", alias = "to-port", deserialize_with = "port")]
    pub internal_port: Option<u16>,
    /// Client-provided description.
    pub description: Option<String>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A port as a number or decimal text; `null` is `None`.
///
/// # Errors
///
/// The value-free error of [`lenient::opt_number`], or one for a number that is no port.
fn port<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    lenient::opt_number(deserializer)?
        .map(u16::try_from)
        .transpose()
        .map_err(|_error| D::Error::invalid_value(Unexpected::Other("a larger number"), &"a port"))
}
