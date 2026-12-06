//! Planners for the multicast, PPPoE and IPv6 options: one catalog request and one CLI line
//! per step, a removal refused before anything is sent when the router lists no such item.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand},
};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::{Value, json};

use super::{
    model::{IgmpRole, Ipv6Subnet, SegmentOption},
    read,
    rows::rows,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, interfaces::listed, planning, planning::validate,
    verification,
};

/// One step of a plan: the catalog path, its body and the CLI line that renders it.
struct Step {
    /// The catalog command.
    path: &'static str,
    /// Its request body.
    body: Value,
    /// The line sent to the router.
    line: String,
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

/// The steps of an IPv6 subnet: the context, then each member that is set.
fn subnet_steps(subnet: &Ipv6Subnet) -> Vec<Step> {
    let name = &subnet.name;
    let mut steps = vec![
        Step::with(
            "ipv6 subnet",
            json!({"name": name.as_str()}),
            format!("ipv6 subnet {name}"),
        ),
        Step::with(
            "ipv6 subnet bind",
            json!({"bind": subnet.bind.as_str()}),
            format!("ipv6 subnet {name} bind {}", subnet.bind),
        ),
    ];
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
    steps
}

/// The steps of one option.
fn steps(option: &SegmentOption) -> Vec<Step> {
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

/// Refuses an option the router's listing or its own values contradict, before anything is
/// sent.
///
/// That is a removal of an item the router does not keep, an option that names an interface
/// the router does not list, and an IPv6 subnet whose members are out of range.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the PPPoE pass-through or the IPv6 subnet a
/// removal names is not listed, or an interface an option names is not listed under exactly
/// that name, [`DomainError::ItemAmbiguous`] when the subnet is listed twice,
/// [`DomainError::Validation`] for a prefix length outside 1 to 128 and for a pass-through
/// that joins an interface to itself, and the read's errors ([`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn require(router: &RouterCtx, option: &SegmentOption) -> Result<()> {
    match option {
        SegmentOption::RemovePppoePass => read::options(router)
            .await?
            .pppoe_pass
            .map(drop)
            .ok_or(DomainError::ItemAbsent),
        SegmentOption::RemoveIpv6Subnet { name } => {
            let options = read::options(router).await?;
            let _held = planning::only(
                options
                    .ipv6_subnets
                    .iter()
                    .filter(|row| row.name == name.as_str()),
            )?;
            Ok(())
        }
        SegmentOption::Ipv6Subnet(subnet) => {
            subnet.check()?;
            listed::require(router, &[subnet.bind.as_str()]).await
        }
        SegmentOption::IgmpRole {
            interface,
            role: _,
            enabled: _,
        } => listed::require(router, &[interface.as_str()]).await,
        SegmentOption::PppoePass { wan, lan } => {
            if wan == lan {
                return Err(DomainError::Validation {
                    issues: vec![ValidationIssue::InvalidValue {
                        field: "lan-iface".to_owned(),
                    }],
                });
            }
            listed::require(router, &[wan.as_str(), lan.as_str()]).await
        }
        SegmentOption::MdnsRelay { enabled: _ }
        | SegmentOption::MdnsEnforce { enabled: _ }
        | SegmentOption::IgmpFastLeave { enabled: _ }
        | SegmentOption::IgmpForce(_) => Ok(()),
    }
}

/// Plans one option: its checks, then one validated request and CLI line per step.
///
/// # Errors
///
/// As [`require`], and [`DomainError::Validation`] when the catalog refuses a step.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads; cancellation changes nothing on the router.
pub(super) async fn plan(router: &RouterCtx, option: &SegmentOption) -> Result<ChangeOp> {
    require(router, option).await?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        rows(option),
        Risk::Write,
        Permission::Write,
        false,
    );
    for step in steps(option) {
        let validated = validate(router, step.path, &step.body)?;
        operation.push(CliCommand::new(step.line, validated)?);
    }
    Ok(operation)
}

/// The protected request of an option plan: every line verified in the running
/// configuration, and the rows of `show rc` that are read back by their own key.
///
/// # Errors
///
/// Returns [`DomainError::Workflow`] or [`DomainError::InvalidResponse`] when a line cannot
/// be given a read-back of its own.
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let mut request = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"domain": "segments"}),
    ))?;
    request.verify.extend(operation.verify.clone());
    Ok(request)
}
