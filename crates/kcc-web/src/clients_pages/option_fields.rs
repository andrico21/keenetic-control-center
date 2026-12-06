//! The settings of the segment options page: which dialogs exist, what each one writes, and
//! how its typed values are checked before anything is sent.
//!
//! A segment option is a setting of the router's multicast or IPv6 service, a limit or a
//! content filter of one segment. A removal names the item by the interface (or the subnet
//! name) in its query and is planned only after the router lists it.

use kcc_domain::{
    dns::{self, DnsChange, configured::FilterKind},
    segments::{
        self,
        options::model::{IgmpRole, IgmpVersion, Options, SegmentOption},
    },
    traffic_shape::model::SegmentLimit,
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    option_checks::{filter_kind, ipv6_subnet, object, required_kind},
    option_plan::Checked,
    speed::checked_shape,
};
use crate::page_kit::{action::Operation, request::Params, submit::Invalid};

/// Longest name accepted, in characters.
pub(super) const NAME_CHARS: usize = 64;

/// A setting of the page, named by its route segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Setting {
    /// The multicast DNS relay and its enforcement.
    Mdns,
    /// The IGMP proxy's fast leave and forced version.
    IgmpProxy,
    /// An interface's IGMP role.
    IgmpRole,
    /// The PPPoE pass-through.
    PppoePass,
    /// Stopping the PPPoE pass-through.
    PppoePassRemove,
    /// An IPv6 subnet.
    Ipv6Subnet,
    /// Removing an IPv6 subnet.
    Ipv6SubnetRemove,
    /// A segment's speed limit.
    Speed,
    /// Removing a segment's speed limit.
    SpeedRemove,
    /// A segment's content filter.
    Filter,
    /// Removing a segment's content filter.
    FilterRemove,
}

impl Setting {
    /// Every setting.
    const ALL: [Self; 11] = [
        Self::Mdns,
        Self::IgmpProxy,
        Self::IgmpRole,
        Self::PppoePass,
        Self::PppoePassRemove,
        Self::Ipv6Subnet,
        Self::Ipv6SubnetRemove,
        Self::Speed,
        Self::SpeedRemove,
        Self::Filter,
        Self::FilterRemove,
    ];

    /// The setting named by the route segment `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|setting| setting.slug() == slug)
    }

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::IgmpProxy => "igmp-proxy",
            Self::IgmpRole => "igmp-role",
            Self::PppoePass => "pppoe-pass",
            Self::PppoePassRemove => "pppoe-pass-remove",
            Self::Ipv6Subnet => "ipv6-subnet",
            Self::Ipv6SubnetRemove => "ipv6-subnet-remove",
            Self::Speed => "speed",
            Self::SpeedRemove => "speed-remove",
            Self::Filter => "filter",
            Self::FilterRemove => "filter-remove",
        }
    }

    /// Whether the setting is a removal, asked first by a plain confirmation.
    pub(super) const fn removes(self) -> bool {
        matches!(
            self,
            Self::PppoePassRemove | Self::Ipv6SubnetRemove | Self::SpeedRemove | Self::FilterRemove
        )
    }

    /// The domain's write and its audit action id.
    pub(super) const fn operation(self) -> Operation {
        match self {
            Self::Mdns => Operation::write(&segments::DESCRIPTOR, "mdns", "web.segments_mdns"),
            Self::IgmpProxy => Operation::write(
                &segments::DESCRIPTOR,
                "igmp_proxy",
                "web.segments_igmp_proxy",
            ),
            Self::IgmpRole => {
                Operation::write(&segments::DESCRIPTOR, "igmp_role", "web.segments_igmp_role")
            }
            Self::PppoePass => Operation::write(
                &segments::DESCRIPTOR,
                "pppoe_pass",
                "web.segments_pppoe_pass",
            ),
            Self::PppoePassRemove => Operation::write(
                &segments::DESCRIPTOR,
                "pppoe_pass",
                "web.segments_pppoe_pass_remove",
            ),
            Self::Ipv6Subnet => Operation::write(
                &segments::DESCRIPTOR,
                "ipv6_subnet",
                "web.segments_ipv6_subnet",
            ),
            Self::Ipv6SubnetRemove => Operation::write(
                &segments::DESCRIPTOR,
                "ipv6_subnet",
                "web.segments_ipv6_subnet_remove",
            ),
            Self::Speed => Operation::write(
                &segments::DESCRIPTOR,
                "speed_limit",
                "web.segments_speed_limit",
            ),
            Self::SpeedRemove => Operation::write(
                &segments::DESCRIPTOR,
                "speed_limit",
                "web.segments_speed_limit_remove",
            ),
            Self::Filter => {
                Operation::write(&dns::DESCRIPTOR, "filter_profile", "web.segments_filter")
            }
            Self::FilterRemove => Operation::write(
                &dns::DESCRIPTOR,
                "filter_profile",
                "web.segments_filter_remove",
            ),
        }
    }

    /// The title of a removal's confirmation and the key of the item it names.
    pub(super) const fn removal_title(self) -> MessageKey {
        match self {
            Self::PppoePassRemove => keys::WEB_OPTIONS_PPPOE_REMOVE_TITLE,
            Self::Ipv6SubnetRemove => keys::WEB_OPTIONS_SUBNET_REMOVE_TITLE,
            Self::SpeedRemove => keys::WEB_OPTIONS_SPEED_REMOVE_TITLE,
            Self::FilterRemove => keys::WEB_OPTIONS_FILTER_REMOVE_TITLE,
            Self::Mdns
            | Self::IgmpProxy
            | Self::IgmpRole
            | Self::PppoePass
            | Self::Ipv6Subnet
            | Self::Speed
            | Self::Filter => keys::WEB_OPTIONS_REMOVE,
        }
    }

    /// Whether `options` list the item `name` of a removal names.
    pub(super) fn lists(self, options: &Options, params: &Params) -> bool {
        let name = params.text("name");
        match self {
            Self::PppoePassRemove => options.pppoe_pass.is_some(),
            Self::Ipv6SubnetRemove => options.ipv6_subnets.iter().any(|row| row.name == name),
            Self::SpeedRemove => options.shapes.interfaces.iter().any(|row| row.name == name),
            Self::FilterRemove => {
                let kind = filter_kind(params);
                options
                    .filters
                    .iter()
                    .any(|row| row.interface == name && Some(row.kind) == kind)
            }
            Self::Mdns
            | Self::IgmpProxy
            | Self::IgmpRole
            | Self::PppoePass
            | Self::Ipv6Subnet
            | Self::Speed
            | Self::Filter => false,
        }
    }

    /// The typed values as a change, or each finding at its field.
    ///
    /// # Errors
    ///
    /// Returns the findings for a name that is not a router name, a rate or prefix length out
    /// of range, and a schedule that is not one router name.
    pub(super) fn check(self, params: &Params) -> Result<Checked, Invalid> {
        let named = |field: &'static str, rule: MessageKey| {
            object(params.text(field)).ok_or_else(|| Invalid::at(field, rule))
        };
        let on = |field: &str| params.text(field) == "on";
        Ok(match self {
            Self::Mdns => Checked::Options(vec![
                SegmentOption::MdnsRelay {
                    enabled: on("relay"),
                },
                SegmentOption::MdnsEnforce {
                    enabled: on("enforce"),
                },
            ]),
            Self::IgmpProxy => Checked::Options(vec![
                SegmentOption::IgmpFastLeave {
                    enabled: on("fast_leave"),
                },
                SegmentOption::IgmpForce(match params.text("version") {
                    "igmp-v1" => Some(IgmpVersion::V1),
                    "igmp-v2" => Some(IgmpVersion::V2),
                    _ => None,
                }),
            ]),
            Self::IgmpRole => Checked::Options(vec![SegmentOption::IgmpRole {
                interface: named("name", keys::WEB_OPTIONS_ERROR_NAME)?,
                role: match params.text("role") {
                    "upstream" => IgmpRole::Upstream,
                    "fork" => IgmpRole::Fork,
                    _ => IgmpRole::Downstream,
                },
                enabled: on("state"),
            }]),
            Self::PppoePass => Checked::Options(vec![SegmentOption::PppoePass {
                wan: named("wan", keys::WEB_OPTIONS_ERROR_NAME)?,
                lan: named("lan", keys::WEB_OPTIONS_ERROR_NAME)?,
            }]),
            Self::PppoePassRemove => Checked::Options(vec![SegmentOption::RemovePppoePass]),
            Self::Ipv6Subnet => {
                Checked::Options(vec![SegmentOption::Ipv6Subnet(ipv6_subnet(params)?)])
            }
            Self::Ipv6SubnetRemove => Checked::Options(vec![SegmentOption::RemoveIpv6Subnet {
                name: named("name", keys::WEB_OPTIONS_ERROR_NAME)?,
            }]),
            Self::Speed => Checked::Speed(SegmentLimit::new(
                named("name", keys::WEB_OPTIONS_ERROR_NAME)?,
                checked_shape(params, true)?,
            )),
            Self::SpeedRemove => {
                Checked::SpeedRemoval(named("name", keys::WEB_OPTIONS_ERROR_NAME)?)
            }
            Self::Filter => {
                let interface = params.text("name").to_owned();
                let filter = params.text("filter").trim().to_owned();
                if object(&filter).is_none() {
                    return Err(Invalid::at("filter", keys::WEB_OPTIONS_ERROR_NAME));
                }
                Checked::Filter(if required_kind(params)? == FilterKind::Preset {
                    DnsChange::AssignInterfacePreset {
                        interface,
                        preset: filter,
                    }
                } else {
                    DnsChange::AssignInterfaceProfile {
                        interface,
                        profile: filter,
                    }
                })
            }
            Self::FilterRemove => {
                let interface = params.text("name").to_owned();
                Checked::Filter(if required_kind(params)? == FilterKind::Preset {
                    DnsChange::RemoveAssignInterfacePreset {
                        interface,
                        preset: None,
                    }
                } else {
                    DnsChange::RemoveAssignInterfaceProfile {
                        interface,
                        profile: None,
                    }
                })
            }
        })
    }
}
