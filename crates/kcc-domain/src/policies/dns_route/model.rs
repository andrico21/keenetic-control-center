//! The typed route of a connection policy by domain list, and its command words.

use core::net::IpAddr;

use serde::Serialize;

/// The words before a route's domain list.
pub(crate) const PREFIX: [&str; 3] = ["dns-proxy", "route", "object-group"];

/// One route of a connection policy to the addresses a domain list resolves to.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PolicyDnsRoute {
    /// The FQDN object group (domain list) the route is for.
    pub group: String,
    /// The next hop, when the route names one.
    pub gateway: Option<String>,
    /// The egress interface, when the route names one.
    pub interface: Option<String>,
    /// Whether the route carries the `auto` keyword.
    pub auto: bool,
    /// Whether the route carries the `reject` keyword.
    pub reject: bool,
}

impl PolicyDnsRoute {
    /// A route of `group` through `interface`.
    #[inline]
    #[must_use]
    pub fn through_interface(group: &str, interface: &str) -> Self {
        Self {
            group: group.to_owned(),
            gateway: None,
            interface: Some(interface.to_owned()),
            auto: false,
            reject: false,
        }
    }

    /// A route of `group` through the next hop `gateway`.
    #[inline]
    #[must_use]
    pub fn through_gateway(group: &str, gateway: &str) -> Self {
        Self {
            group: group.to_owned(),
            gateway: Some(gateway.to_owned()),
            interface: None,
            auto: false,
            reject: false,
        }
    }

    /// A route of `group` through the optional `gateway` and `interface` (at least one is
    /// needed for the route to plan), with the flags `(auto, reject)`.
    #[inline]
    #[must_use]
    pub fn new(
        group: &str,
        gateway: Option<String>,
        interface: Option<String>,
        flags: (bool, bool),
    ) -> Self {
        Self {
            group: group.to_owned(),
            gateway,
            interface,
            auto: flags.0,
            reject: flags.1,
        }
    }

    /// The routes by domain list among the configured command lines `lines` of one policy.
    #[inline]
    #[must_use]
    pub fn in_lines(lines: &[Vec<String>]) -> Vec<Self> {
        lines
            .iter()
            .filter_map(|words| Self::from_words(words))
            .collect()
    }

    /// The words of the route after `object-group`, without its flags: the key that
    /// names the route.
    pub(crate) fn key(&self) -> Vec<String> {
        let mut words = PREFIX.map(str::to_owned).to_vec();
        words.push(self.group.clone());
        words.extend(self.gateway.clone());
        words.extend(self.interface.clone());
        words
    }

    /// The command words of the route: its key and the flags it carries.
    pub(crate) fn words(&self) -> Vec<String> {
        let mut words = self.key();
        for (set, keyword) in [(self.auto, "auto"), (self.reject, "reject")] {
            if set {
                words.push(keyword.to_owned());
            }
        }
        words
    }

    /// The route the command words `words` of a policy line are, or `None` for another
    /// line.
    ///
    /// The target words follow the list before `auto` and `reject`; one is a gateway when
    /// it is an IP address and an interface otherwise, and two are a gateway and an
    /// interface.
    pub(crate) fn from_words(words: &[String]) -> Option<Self> {
        let after_prefix = words.strip_prefix(PREFIX.map(str::to_owned).as_slice())?;
        let (group, rest) = after_prefix.split_first()?;
        let mut route = Self {
            group: group.clone(),
            gateway: None,
            interface: None,
            auto: false,
            reject: false,
        };
        let targets = rest
            .iter()
            .take_while(|word| !matches!(word.as_str(), "auto" | "reject"))
            .collect::<Vec<_>>();
        match targets.as_slice() {
            [] => {}
            [single] if single.parse::<IpAddr>().is_ok() => route.gateway = Some((*single).clone()),
            [single] => route.interface = Some((*single).clone()),
            [gateway, interface] if gateway.parse::<IpAddr>().is_ok() => {
                route.gateway = Some((*gateway).clone());
                route.interface = Some((*interface).clone());
            }
            _ => return None,
        }
        for flag in rest.iter().skip(targets.len()) {
            match flag.as_str() {
                "auto" => route.auto = true,
                "reject" => route.reject = true,
                _ => return None,
            }
        }
        Some(route)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::PolicyDnsRoute;

    /// The words of a route read back as the route, whichever target it names.
    #[test]
    fn a_routes_words_read_back_as_the_route() {
        let mut both = PolicyDnsRoute::through_interface("list-1", "Bridge0");
        both.gateway = Some("192.0.2.1".to_owned());
        both.auto = true;
        both.reject = true;
        for route in [
            PolicyDnsRoute::through_interface("list-1", "ISP"),
            PolicyDnsRoute::through_gateway("list-1", "2001:db8::1"),
            both,
        ] {
            assert_eq!(PolicyDnsRoute::from_words(&route.words()), Some(route));
        }
    }

    /// Another line, a route without a list and one with a third target or an unknown flag are
    /// not routes.
    #[test]
    fn other_lines_are_not_routes() {
        for line in [
            "permit global ISP",
            "dns-proxy route object-group",
            "dns-proxy route object-group list-1 a b c",
            "dns-proxy route object-group list-1 ISP never",
        ] {
            let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            assert_eq!(PolicyDnsRoute::from_words(&words), None, "{line}");
        }
    }
}
