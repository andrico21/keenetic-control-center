//! Planners for the multicast, PPPoE and IPv6 options.
//!
//! One catalog request and one CLI line per step, a removal refused before anything is sent
//! when the router lists no such item, and every plan read back as the complete line with the
//! rows of its family beside it.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand},
};
use kcc_catalog::{Risk, ValidationIssue};
use kcc_rci::ObjectName;
use serde_json::json;

use super::{
    model::{Ipv6Subnet, SegmentOption},
    read,
    rows::rows,
    steps::{Part, steps},
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    beside::{Scope, beside},
    interfaces::listed,
    planning::{self, validate},
    verification,
};

/// The lines of the multicast DNS relay: `mdns ...`.
const MDNS: &[Option<&str>] = &[Some("mdns")];

/// The lines of the IGMP proxy: `igmp-proxy ...`.
const IGMP_PROXY: &[Option<&str>] = &[Some("igmp-proxy")];

/// The IGMP roles of every interface: `interface <name> igmp ...`.
const IGMP_ROLES: &[Option<&str>] = &[Some("interface"), None, Some("igmp")];

/// The PPPoE pass-through: `pppoe pass ...`.
const PPPOE: &[Option<&str>] = &[Some("pppoe"), Some("pass")];

/// The IPv6 subnets: `ipv6 subnet ...`.
const SUBNETS: &[Option<&str>] = &[Some("ipv6"), Some("subnet")];

/// The family an option's lines belong to and the words that name the item it changes.
///
/// The lines of an IPv6 subnet are members of its context line, so none of them is read as a
/// stale longer version of another.
const fn scope(option: &SegmentOption) -> Scope<'static> {
    match option {
        SegmentOption::MdnsRelay { enabled: _ } | SegmentOption::MdnsEnforce { enabled: _ } => {
            Scope {
                family: MDNS,
                identity: 3,
                complete: true,
            }
        }
        SegmentOption::IgmpFastLeave { enabled: _ } | SegmentOption::IgmpForce(_) => Scope {
            family: IGMP_PROXY,
            identity: 2,
            complete: true,
        },
        SegmentOption::IgmpRole {
            interface: _,
            role: _,
            enabled: _,
        } => Scope {
            family: IGMP_ROLES,
            identity: 4,
            complete: true,
        },
        SegmentOption::PppoePass { wan: _, lan: _ } | SegmentOption::RemovePppoePass => Scope {
            family: PPPOE,
            identity: 3,
            complete: true,
        },
        SegmentOption::Ipv6Subnet(_) | SegmentOption::RemoveIpv6Subnet { name: _ } => Scope {
            family: SUBNETS,
            identity: 3,
            complete: false,
        },
    }
}

/// Refuses a subnet named like a keyword of the commands that follow a subnet's name.
///
/// A line `ipv6 subnet bind ...` could not tell the subnet from its bind, so the words of the
/// subnet's own commands (the catalog's, matched in any letter case as the catalog matches
/// keywords) and `no` are no subnet's name.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an invalid `name` member.
fn refuse_keyword(router: &RouterCtx, name: &ObjectName) -> Result<()> {
    let taken = |word: &str| word.eq_ignore_ascii_case(name.as_str());
    let own = router
        .catalog
        .commands()
        .filter_map(|command| command.path.strip_prefix("ipv6 subnet "))
        .flat_map(str::split_whitespace)
        .any(taken);
    if own || taken("no") {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "name".to_owned(),
            }],
        });
    }
    Ok(())
}

/// `subnet` bound to the row its segment resolves to.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a prefix length outside 1 to 128 and a name that is a
/// keyword, [`DomainError::ItemAbsent`] when the router does not list the segment, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn bound(router: &RouterCtx, subnet: &Ipv6Subnet) -> Result<Ipv6Subnet> {
    subnet.check()?;
    refuse_keyword(router, &subnet.name)?;
    let row = listed::read(router).await?.row(subnet.bind.as_str())?;
    Ok(Ipv6Subnet {
        bind: row.id,
        ..subnet.clone()
    })
}

/// `option` as the router's listing allows it, before anything is sent: a removal names an
/// item the router lists, an interface is the row its name resolves to, and the values are in
/// range.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the PPPoE pass-through or the IPv6 subnet a
/// removal names is not listed, or an interface an option names is not listed,
/// [`DomainError::ItemAmbiguous`] when the subnet is listed twice,
/// [`DomainError::Validation`] for a prefix length outside 1 to 128 and for a pass-through
/// that joins an interface to itself, and the read's errors ([`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn resolved(router: &RouterCtx, option: &SegmentOption) -> Result<SegmentOption> {
    match option {
        SegmentOption::RemovePppoePass => {
            drop(
                read::options(router)
                    .await?
                    .pppoe_pass
                    .ok_or(DomainError::ItemAbsent)?,
            );
        }
        SegmentOption::RemoveIpv6Subnet { name } => {
            let options = read::options(router).await?;
            let _held = planning::only(
                options
                    .ipv6_subnets
                    .iter()
                    .filter(|row| row.name == name.as_str()),
            )?;
        }
        SegmentOption::Ipv6Subnet(subnet) => {
            return Ok(SegmentOption::Ipv6Subnet(bound(router, subnet).await?));
        }
        SegmentOption::IgmpRole {
            interface,
            role,
            enabled,
        } => {
            let row = listed::read(router).await?.row(interface.as_str())?;
            return Ok(SegmentOption::IgmpRole {
                interface: row.id,
                role: *role,
                enabled: *enabled,
            });
        }
        SegmentOption::PppoePass { wan, lan } => {
            let listing = listed::read(router).await?;
            let (from, to) = (listing.row(wan.as_str())?, listing.row(lan.as_str())?);
            if from.id == to.id {
                return Err(DomainError::Validation {
                    issues: vec![ValidationIssue::InvalidValue {
                        field: "lan-iface".to_owned(),
                    }],
                });
            }
            return Ok(SegmentOption::PppoePass {
                wan: from.id,
                lan: to.id,
            });
        }
        SegmentOption::MdnsRelay { enabled: _ }
        | SegmentOption::MdnsEnforce { enabled: _ }
        | SegmentOption::IgmpFastLeave { enabled: _ }
        | SegmentOption::IgmpForce(_) => {}
    }
    Ok(option.clone())
}

/// The change of `part` of the already resolved `option`: one validated request and CLI line
/// per step, the rows read back by their key, and the family read back beside them.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses a step, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download.
async fn change(router: &RouterCtx, option: &SegmentOption, part: Part) -> Result<ChangeOp> {
    let mut operation = ChangeOp::new(
        Vec::new(),
        rows(option, part),
        Risk::Write,
        Permission::Write,
        false,
    );
    for step in steps(option).into_iter().filter(|step| part.keeps(step)) {
        let validated = validate(router, step.path, &step.body)?;
        operation.push(CliCommand::new(step.line, validated)?);
    }
    beside(router, operation, scope(option)).await
}

/// Plans one option: its checks, then one validated request and CLI line per step.
///
/// # Errors
///
/// As [`resolved`], and [`DomainError::Validation`] when the catalog refuses a step.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads; cancellation changes nothing on the router.
pub(super) async fn plan(router: &RouterCtx, option: &SegmentOption) -> Result<ChangeOp> {
    change(router, &resolved(router, option).await?, Part::All).await
}

/// The subnet bound to the row its segment resolves to, and the two changes that add it:
/// building it (the context and its members) and binding it to its segment.
///
/// # Errors
///
/// As [`plan`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads; cancellation changes nothing on the router.
pub(super) async fn subnet_changes(
    router: &RouterCtx,
    subnet: &Ipv6Subnet,
) -> Result<(Ipv6Subnet, ChangeOp, ChangeOp)> {
    let placed = bound(router, subnet).await?;
    let option = SegmentOption::Ipv6Subnet(placed.clone());
    Ok((
        placed,
        change(router, &option, Part::Build).await?,
        change(router, &option, Part::Bind).await?,
    ))
}

/// The removal of the subnet `name`, with no check that the router lists it: the undoing of an
/// addition whose state is not known.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request.
pub(super) fn subnet_removal(router: &RouterCtx, name: &ObjectName) -> Result<ChangeOp> {
    let removal = SegmentOption::RemoveIpv6Subnet { name: name.clone() };
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    for step in steps(&removal) {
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
