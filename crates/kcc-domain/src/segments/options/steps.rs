//! The steps of the multicast, PPPoE and IPv6 options: one catalog path, body and CLI line each.

use serde_json::{Value, json};

use super::model::{IgmpRole, Ipv6Subnet, SegmentOption};

/// One step of a plan: the catalog path, its body and the CLI line that renders it.
pub(super) struct Step {
    /// The catalog command.
    pub path: &'static str,
    /// Its request body.
    pub body: Value,
    /// The line sent to the router.
    pub line: String,
}

impl Step {
    /// A setting that is on with `line`, or off with `no <line>`.
    fn flag(path: &'static str, line: String, on: bool) -> Self {
        if on {
            Self {
                path,
                body: json!({}),
                line,
            }
        } else {
            Self {
                path,
                body: json!({"no": true}),
                line: format!("no {line}"),
            }
        }
    }

    /// A setting with the argument members `body`.
    const fn with(path: &'static str, body: Value, line: String) -> Self {
        Self { path, body, line }
    }
}

/// The catalog path of an IGMP role.
const fn role_path(role: IgmpRole) -> &'static str {
    match role {
        IgmpRole::Upstream => "interface igmp upstream",
        IgmpRole::Downstream => "interface igmp downstream",
        IgmpRole::Fork => "interface igmp fork",
    }
}

/// The catalog path of the step that binds a subnet to its segment.
const BIND: &str = "ipv6 subnet bind";

/// The steps of an IPv6 subnet: the context, then each member that is set, and the bind to
/// the segment last, so the bind can be sent as a change of its own.
fn subnet_steps(subnet: &Ipv6Subnet) -> Vec<Step> {
    let name = &subnet.name;
    let mut steps = vec![Step::with(
        "ipv6 subnet",
        json!({"name": name.as_str()}),
        format!("ipv6 subnet {name}"),
    )];
    if let Some(mode) = subnet.mode {
        steps.push(Step::with(
            "ipv6 subnet mode",
            json!({"mode": mode.keyword()}),
            format!("ipv6 subnet {name} mode {}", mode.keyword()),
        ));
    }
    if let Some(number) = subnet.number {
        steps.push(Step::with(
            "ipv6 subnet number",
            json!({"number": number}),
            format!("ipv6 subnet {name} number {number}"),
        ));
    }
    if let Some(length) = subnet.prefix_length {
        steps.push(Step::with(
            "ipv6 subnet prefix length",
            json!({"length": length}),
            format!("ipv6 subnet {name} prefix length {length}"),
        ));
    }
    if let Some(delegate) = subnet.delegate {
        steps.push(Step::with(
            "ipv6 subnet prefix delegate",
            json!({"delegate": delegate}),
            format!("ipv6 subnet {name} prefix delegate {delegate}"),
        ));
    }
    steps.push(Step::with(
        BIND,
        json!({"bind": subnet.bind.as_str()}),
        format!("ipv6 subnet {name} bind {}", subnet.bind),
    ));
    steps
}

/// Which steps of an option one change carries: all of them, or an IPv6 subnet's two changes,
/// the building of the subnet and its bind to the segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Part {
    /// Every step.
    All,
    /// Every step but the bind.
    Build,
    /// The bind only.
    Bind,
}

impl Part {
    /// Whether the change of this part carries `step`.
    pub(super) fn keeps(self, step: &Step) -> bool {
        match self {
            Self::All => true,
            Self::Build => step.path != BIND,
            Self::Bind => step.path == BIND,
        }
    }
}

/// The steps of one option.
pub(super) fn steps(option: &SegmentOption) -> Vec<Step> {
    match option {
        SegmentOption::MdnsRelay { enabled } => vec![Step::flag(
            "mdns reflector disable",
            "mdns reflector disable".to_owned(),
            !enabled,
        )],
        SegmentOption::MdnsEnforce { enabled } => vec![Step::flag(
            "mdns reflector enforce",
            "mdns reflector enforce".to_owned(),
            *enabled,
        )],
        SegmentOption::IgmpFastLeave { enabled } => vec![Step::flag(
            "igmp-proxy fast-leave",
            "igmp-proxy fast-leave".to_owned(),
            *enabled,
        )],
        SegmentOption::IgmpForce(Some(version)) => vec![Step::with(
            "igmp-proxy force",
            json!({"protocol": version.keyword()}),
            format!("igmp-proxy force {}", version.keyword()),
        )],
        SegmentOption::IgmpForce(None) => vec![Step::with(
            "igmp-proxy force",
            json!({"no": true}),
            "no igmp-proxy force".to_owned(),
        )],
        SegmentOption::IgmpRole {
            interface,
            role,
            enabled,
        } => vec![Step::flag(
            role_path(*role),
            format!("interface {interface} igmp {}", role.keyword()),
            *enabled,
        )],
        SegmentOption::PppoePass { wan, lan } => vec![Step::with(
            "pppoe pass",
            json!({"wan-iface": wan.as_str(), "lan-iface": lan.as_str()}),
            format!("pppoe pass through {wan} {lan}"),
        )],
        SegmentOption::RemovePppoePass => vec![Step::with(
            "pppoe pass",
            json!({"no": true}),
            "no pppoe pass through".to_owned(),
        )],
        SegmentOption::Ipv6Subnet(subnet) => subnet_steps(subnet),
        SegmentOption::RemoveIpv6Subnet { name } => vec![Step::with(
            "ipv6 subnet",
            json!({"name": name.as_str(), "no": true}),
            format!("no ipv6 subnet {name}"),
        )],
    }
}
