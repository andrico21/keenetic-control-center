//! The options of a segment and of the router's multicast and IPv6 services: what kcc
//! changes and what a router lists.

use kcc_catalog::ValidationIssue;
use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    DomainError, dns::configured::FilterAssignment, lenient, traffic_shape::model::Shapes,
};

/// The IGMP version `igmp-proxy force` pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum IgmpVersion {
    /// IGMP version 1.
    V1,
    /// IGMP version 2.
    V2,
}

impl IgmpVersion {
    /// The router keyword.
    pub(super) const fn keyword(self) -> &'static str {
        match self {
            Self::V1 => "igmp-v1",
            Self::V2 => "igmp-v2",
        }
    }
}

/// What a segment's interface does in the IGMP proxy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum IgmpRole {
    /// The interface faces the multicast source (the IPTV provider).
    Upstream,
    /// The interface faces the viewers.
    Downstream,
    /// The interface forwards the multicast group to its own listeners as well.
    Fork,
}

impl IgmpRole {
    /// The router keyword, also the catalog path's last word.
    pub(super) const fn keyword(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Downstream => "downstream",
            Self::Fork => "fork",
        }
    }
}

/// How a subnet hands out IPv6 addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Ipv6Mode {
    /// Stateless address autoconfiguration.
    Slaac,
    /// `DHCPv6`.
    Dhcp,
}

impl Ipv6Mode {
    /// The router keyword.
    pub(super) const fn keyword(self) -> &'static str {
        match self {
            Self::Slaac => "slaac",
            Self::Dhcp => "dhcp",
        }
    }
}

/// One IPv6 subnet of a segment: its name, the segment's interface it is bound to, and the
/// members kcc sets (`None` leaves the router's own).
///
/// The IPv6 name servers a subnet announces are not here: the catalog types the addresses of
/// `ipv6 subnet dns-server` as a keyword and has no member for its `disable` form, so no
/// request for them validates. The servers a router lists are shown by [`Ipv6SubnetRow`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Ipv6Subnet {
    /// The subnet's name, such as `Default`.
    pub name: ObjectName,
    /// The segment's interface the subnet is bound to.
    pub bind: ObjectName,
    /// How addresses are handed out.
    pub mode: Option<Ipv6Mode>,
    /// The prefix length, from 1 to 128.
    pub prefix_length: Option<u8>,
    /// The delegated prefix the subnet is cut from.
    pub delegate: Option<u16>,
    /// The subnet's number.
    pub number: Option<u16>,
}

impl Ipv6Subnet {
    /// A subnet `name` bound to `bind`, the other members left to the router.
    #[inline]
    #[must_use]
    pub const fn new(name: ObjectName, bind: ObjectName) -> Self {
        Self {
            name,
            bind,
            mode: None,
            prefix_length: None,
            delegate: None,
            number: None,
        }
    }

    /// Refuses a prefix length outside 1 to 128 before any request.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] with an invalid `length` member.
    pub(super) fn check(&self) -> crate::Result<()> {
        if self
            .prefix_length
            .is_some_and(|length| !(1..=128).contains(&length))
        {
            return Err(DomainError::Validation {
                issues: vec![ValidationIssue::InvalidValue {
                    field: "length".to_owned(),
                }],
            });
        }
        Ok(())
    }
}

/// One typed change of a multicast or IPv6 option.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SegmentOption {
    /// Relay multicast DNS between segments (`mdns reflector`); off is `reflector disable`.
    MdnsRelay {
        /// Whether the relay runs.
        enabled: bool,
    },
    /// Relay multicast DNS even where the router would not (`mdns reflector enforce`).
    MdnsEnforce {
        /// Whether the relay is enforced.
        enabled: bool,
    },
    /// Leave a multicast group at once when a viewer asks (`igmp-proxy fast-leave`).
    IgmpFastLeave {
        /// Whether fast leave is on.
        enabled: bool,
    },
    /// Pin the IGMP version (`igmp-proxy force`); `None` lets the router negotiate.
    IgmpForce(Option<IgmpVersion>),
    /// Give a segment's interface an IGMP proxy role, or take it away.
    IgmpRole {
        /// The segment's interface (or the interface facing the provider).
        interface: ObjectName,
        /// The role.
        role: IgmpRole,
        /// Whether the interface has the role.
        enabled: bool,
    },
    /// Let PPPoE frames pass between a WAN interface and a segment (`pppoe pass through`).
    PppoePass {
        /// The interface facing the provider.
        wan: ObjectName,
        /// The segment's interface.
        lan: ObjectName,
    },
    /// Stop the PPPoE pass-through.
    RemovePppoePass,
    /// Create or change an IPv6 subnet.
    Ipv6Subnet(Ipv6Subnet),
    /// Remove an IPv6 subnet.
    RemoveIpv6Subnet {
        /// The subnet's name.
        name: ObjectName,
    },
}

/// The multicast DNS relay as the router lists it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct MdnsState {
    /// Whether the relay is off (`reflector disable`).
    pub disabled: bool,
    /// Whether the relay is enforced.
    pub enforced: bool,
}

/// The IGMP proxy as the router lists it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct IgmpState {
    /// Whether fast leave is on.
    pub fast_leave: bool,
    /// The pinned IGMP version keyword, when one is.
    pub force: Option<String>,
}

/// The IGMP roles of one interface.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct IgmpRoles {
    /// The interface's id.
    pub interface: String,
    /// Whether it faces the multicast source.
    pub upstream: bool,
    /// Whether it faces the viewers.
    pub downstream: bool,
    /// Whether it forks the group to its own listeners.
    pub fork: bool,
}

/// The PPPoE pass-through pair as the router lists it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PppoePass {
    /// The interface facing the provider.
    #[serde(alias = "wan-iface", deserialize_with = "lenient::opt_text")]
    pub wan: Option<String>,
    /// The segment's interface.
    #[serde(alias = "lan-iface", deserialize_with = "lenient::opt_text")]
    pub lan: Option<String>,
}

/// One IPv6 subnet as the router lists it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Ipv6SubnetRow {
    /// The subnet's name.
    pub name: String,
    /// The interface it is bound to.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub bind: Option<String>,
    /// How addresses are handed out: the one keyword the router reports.
    #[serde(deserialize_with = "super::read::keyword")]
    pub mode: Option<String>,
    /// The subnet's number, as the router's text (the capture keeps it as a string that is
    /// not always a plain whole number).
    #[serde(deserialize_with = "lenient::opt_text")]
    pub number: Option<String>,
    /// The prefix, with its length and delegation.
    pub prefix: PrefixRow,
    /// The `dns-server` member as the router lists it (`disable`, or the addresses).
    #[serde(rename = "dns-server")]
    pub dns_server: Option<Value>,
}

/// The prefix members of an IPv6 subnet.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PrefixRow {
    /// The prefix length.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub length: Option<u64>,
    /// The delegated prefix.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub delegate: Option<u64>,
}

/// Every option of the multicast and IPv6 services and of the segments the router lists.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Options {
    /// The multicast DNS relay.
    pub mdns: MdnsState,
    /// The IGMP proxy.
    pub igmp: IgmpState,
    /// The interfaces that have an IGMP role.
    pub igmp_roles: Vec<IgmpRoles>,
    /// The PPPoE pass-through, when one is set.
    pub pppoe_pass: Option<PppoePass>,
    /// The IPv6 subnets.
    pub ipv6_subnets: Vec<Ipv6SubnetRow>,
    /// The content-filter assignments of interfaces.
    pub filters: Vec<FilterAssignment>,
    /// The speed limits, with those of the segments.
    pub shapes: Shapes,
}
