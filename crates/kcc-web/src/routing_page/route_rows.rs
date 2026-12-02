//! The static routes of the routing views, from the rows `show rc ip route` and `show rc ipv6
//! route` keep: every route the router is configured with, which the page can remove.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use kcc_domain::routing::model::{ConfiguredRoute, Ipv4Route, Ipv6Route, RouteTableEntry};
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_rci::ObjectName;

use crate::{page_kit::values, table::rows::SortKey};

/// The address family of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The `family` parameter value.
    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    /// The family a `family` parameter names; IPv4 when absent.
    pub(crate) fn from_slug(slug: Option<&str>) -> Option<Self> {
        match slug.unwrap_or("ipv4") {
            "ipv4" => Some(Self::V4),
            "ipv6" => Some(Self::V6),
            _ => None,
        }
    }

    /// The routing write of this family in the domain descriptor.
    pub(crate) const fn operation(self) -> &'static str {
        match self {
            Self::V4 => "ipv4_route",
            Self::V6 => "ipv6_route",
        }
    }

    /// The CLI command of this family's routes.
    pub(crate) const fn command(self) -> &'static str {
        match self {
            Self::V4 => "ip route",
            Self::V6 => "ipv6 route",
        }
    }

    /// The family's label.
    pub(crate) const fn label(self) -> MessageKey {
        match self {
            Self::V4 => keys::WEB_ROUTING_IPV4,
            Self::V6 => keys::WEB_ROUTING_IPV6,
        }
    }
}

/// One static route as the router stores it.
///
/// Two routes are the same route when they have the same family, destination, mask,
/// gateway, interface and metric: the words of the line that removes it. The router's note
/// on the route is shown, not part of that key.
#[derive(Debug, Clone)]
pub(crate) struct StaticRoute {
    /// Address family.
    family: Family,
    /// IPv4 network or IPv6 prefix.
    destination: String,
    /// IPv4 network mask.
    mask: Option<String>,
    /// Next hop.
    gateway: Option<String>,
    /// Egress interface.
    interface: Option<String>,
    /// Route metric.
    metric: Option<u32>,
    /// The router's note on the route.
    comment: Option<String>,
}

impl PartialEq for StaticRoute {
    fn eq(&self, other: &Self) -> bool {
        self.family == other.family
            && self.destination == other.destination
            && self.mask == other.mask
            && self.gateway == other.gateway
            && self.interface == other.interface
            && self.metric == other.metric
    }
}

impl Eq for StaticRoute {}

impl StaticRoute {
    /// A route of `family` to `destination` (and `mask` for IPv4) through `gateway`
    /// and/or `interface`, with `metric`.
    pub(crate) fn new(
        family: Family,
        (destination, mask): (String, Option<String>),
        (gateway, interface): (Option<String>, Option<String>),
        metric: Option<u32>,
    ) -> Self {
        Self {
            family,
            destination,
            mask,
            gateway,
            interface,
            metric,
            comment: None,
        }
    }

    /// The route a router keeps in its configuration.
    pub(crate) fn from_configured(family: Family, route: &ConfiguredRoute) -> Self {
        let mut found = Self::new(
            family,
            (route.destination.clone(), route.mask.clone()),
            (route.gateway.clone(), route.interface.clone()),
            route.metric,
        );
        found.comment = route.comment.clone().filter(|note| !note.is_empty());
        found
    }

    /// The static route of a routing-table row that gives the command it was added with.
    ///
    /// Only rows marked static whose command has the shape the router stores (network, mask,
    /// gateway or interface, interface, metric) are routes.
    pub(crate) fn from_entry(family: Family, entry: &RouteTableEntry) -> Option<Self> {
        if entry.is_static != Some(true) {
            return None;
        }
        let words = entry.command.as_slice();
        let (destination, mask, rest) = match (family, words) {
            (Family::V4, [network, mask, rest @ ..]) => (network, Some(mask.clone()), rest),
            (Family::V6, [prefix, rest @ ..]) => (prefix, None, rest),
            (Family::V4 | Family::V6, _) => return None,
        };
        let (leading_gateway, after_gateway) = match rest {
            [first, tail @ ..] if first.parse::<IpAddr>().is_ok() => (Some(first.clone()), tail),
            _ => (None, rest),
        };
        let (interface, after_interface) = match after_gateway {
            [first, tail @ ..] if first.parse::<u32>().is_err() => (Some(first.clone()), tail),
            _ => (None, after_gateway),
        };
        // `ipv6 route <prefix> <interface> <gateway>`: the gateway follows the interface.
        let (gateway, tail) = match (family, leading_gateway, after_interface) {
            (Family::V6, None, [last]) if last.parse::<IpAddr>().is_ok() => {
                (Some(last.clone()), &[][..])
            }
            (_, found, remaining) => (found, remaining),
        };
        let metric = match (family, tail) {
            (_, []) => None,
            (Family::V4, [number]) => Some(number.parse::<u32>().ok()?),
            (Family::V4 | Family::V6, _) => return None,
        };
        (gateway.is_some() || interface.is_some()).then(|| {
            Self::new(
                family,
                (destination.clone(), mask),
                (gateway, interface),
                metric,
            )
        })
    }

    /// Address family.
    pub(crate) const fn family(&self) -> Family {
        self.family
    }

    /// The destination as people read it: `network/prefix` for a dotted mask.
    pub(crate) fn destination(&self) -> String {
        let bits = self
            .mask
            .as_deref()
            .and_then(|mask| mask.parse::<Ipv4Addr>().ok())
            .map(|mask| u32::from(mask).count_ones());
        match (bits, &self.mask) {
            (Some(prefix), _) => format!("{}/{prefix}", self.destination),
            (None, Some(mask)) => format!("{} {mask}", self.destination),
            (None, None) => self.destination.clone(),
        }
    }

    /// Next hop.
    pub(crate) fn gateway(&self) -> Option<&str> {
        self.gateway.as_deref()
    }

    /// Egress interface.
    pub(crate) fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// Route metric.
    pub(crate) const fn metric(&self) -> Option<u32> {
        self.metric
    }

    /// The router's note on the route.
    pub(crate) fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// The command that adds the route, as the router stores it.
    pub(crate) fn stored(&self) -> String {
        let metric = self.metric.map(|value| value.to_string());
        let (first, second) = match self.family {
            Family::V4 => (self.gateway.as_deref(), self.interface.as_deref()),
            Family::V6 => (self.interface.as_deref(), self.gateway.as_deref()),
        };
        let words = [
            Some(self.destination.as_str()),
            self.mask.as_deref(),
            first,
            second,
            metric.as_deref(),
        ];
        let tail = words.into_iter().flatten().collect::<Vec<_>>().join(" ");
        format!("{} {tail}", self.family.command())
    }

    /// The query pairs naming the route in an action URL.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            ("family", self.family.slug().to_owned()),
            ("destination", self.destination.clone()),
        ];
        let optional = [
            ("mask", self.mask.clone()),
            ("gateway", self.gateway.clone()),
            ("interface", self.interface.clone()),
            ("metric", self.metric.map(|value| value.to_string())),
        ];
        pairs.extend(
            optional
                .into_iter()
                .filter_map(|(name, value)| value.map(|text| (name, text))),
        );
        pairs
    }

    /// The domain's IPv4 route, for planning.
    pub(crate) fn ipv4(&self) -> Ipv4Route {
        let mut route = Ipv4Route::network(&self.destination, "", "");
        route.mask.clone_from(&self.mask);
        route.gateway.clone_from(&self.gateway);
        route.interface.clone_from(&self.interface);
        route.metric = self.metric;
        route
    }

    /// The domain's IPv6 route, for planning.
    pub(crate) fn ipv6(&self) -> Ipv6Route {
        let mut route = Ipv6Route::via_gateway(&self.destination, "");
        route.gateway.clone_from(&self.gateway);
        route.interface.clone_from(&self.interface);
        route
    }

    /// Whether every value is in its family's form: addresses, mask, interface name.
    pub(crate) fn well_formed(&self) -> bool {
        let address = |text: &str| match self.family {
            Family::V4 => text.parse::<Ipv4Addr>().is_ok(),
            Family::V6 => text.parse::<Ipv6Addr>().is_ok(),
        };
        let destination = match self.family {
            Family::V4 => {
                (address(&self.destination)
                    && self
                        .mask
                        .as_deref()
                        .is_none_or(|mask| values::netmask(mask).is_some()))
                    || (self.destination == "default" && self.mask.is_none())
            }
            Family::V6 => {
                (prefix(&self.destination).is_some() || self.destination == "default")
                    && self.mask.is_none()
            }
        };
        destination
            && self.gateway.as_deref().is_none_or(address)
            && self
                .interface
                .as_deref()
                .is_none_or(|name| name.parse::<ObjectName>().is_ok())
            && (self.gateway.is_some() || self.interface.is_some())
            && (self.family == Family::V4 || self.metric.is_none())
    }
}

/// The IPv6 prefix `text`, such as `2001:db8::/32`: its address and length.
pub(crate) fn prefix(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (address, length) = text.split_once('/')?;
    let bits = length.parse::<u8>().ok().filter(|bits| *bits <= 128)?;
    Some((address.parse::<Ipv6Addr>().ok()?, bits))
}

/// The sort key of an address: IPv4 by number, anything else as text.
pub(crate) fn address_key(text: &str) -> SortKey {
    let head = text.split(['/', ' ']).next().unwrap_or_default();
    head.parse::<Ipv4Addr>().map_or_else(
        |_| SortKey::text(text),
        |address| SortKey::Number(i128::from(u32::from(address))),
    )
}

/// The sort key of an optional text, missing last.
pub(crate) fn text_key(value: Option<&str>) -> SortKey {
    value.map_or(SortKey::Missing, SortKey::text)
}

/// The static routes of the configured `routes`.
pub(crate) fn static_routes(family: Family, routes: &[ConfiguredRoute]) -> Vec<StaticRoute> {
    routes
        .iter()
        .map(|route| StaticRoute::from_configured(family, route))
        .collect()
}

#[cfg(test)]
#[path = "route_rows_tests.rs"]
mod tests;
