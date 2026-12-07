//! The `segments` commands beyond the lifecycle: the multicast, PPPoE and IPv6 options and the
//! speed limit of a segment.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError,
    segments::options::{
        self,
        error::OptionError,
        model::{IgmpRole, IgmpVersion, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};
use kcc_rci::ObjectName;

use super::{
    args_dom_speed::{IgmpRoleChoice, IgmpVersionChoice, Ipv6ModeChoice, SegmentOptionCommand},
    change::{Gate, applied},
    domains::Session,
    exit::{Failure, Outcome},
};

/// `text` as a router object name.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`], like any value that is not one router CLI word.
fn name(text: &str) -> Result<ObjectName, DomainError> {
    text.parse().map_err(|_error| DomainError::InvalidCliToken)
}

/// The options one `mdns`, `igmp-proxy`, `igmp-role`, `pppoe-pass` or `ipv6-subnet` command
/// names.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one router CLI word.
fn changes(command: SegmentOptionCommand) -> Result<Vec<SegmentOption>, DomainError> {
    let mut found = Vec::new();
    match command {
        SegmentOptionCommand::Mdns { relay, enforce } => {
            found.extend(relay.map(|state| SegmentOption::MdnsRelay {
                enabled: state.enabled(),
            }));
            found.extend(enforce.map(|state| SegmentOption::MdnsEnforce {
                enabled: state.enabled(),
            }));
        }
        SegmentOptionCommand::IgmpProxy {
            fast_leave,
            igmp_version,
        } => {
            found.extend(fast_leave.map(|state| SegmentOption::IgmpFastLeave {
                enabled: state.enabled(),
            }));
            found.extend(igmp_version.map(|chosen| {
                SegmentOption::IgmpForce(match chosen {
                    IgmpVersionChoice::V1 => Some(IgmpVersion::V1),
                    IgmpVersionChoice::V2 => Some(IgmpVersion::V2),
                    IgmpVersionChoice::Auto => None,
                })
            }));
        }
        SegmentOptionCommand::IgmpRole {
            interface,
            role,
            state,
        } => found.push(SegmentOption::IgmpRole {
            interface: name(&interface)?,
            role: match role {
                IgmpRoleChoice::Upstream => IgmpRole::Upstream,
                IgmpRoleChoice::Downstream => IgmpRole::Downstream,
                IgmpRoleChoice::Fork => IgmpRole::Fork,
            },
            enabled: state.enabled(),
        }),
        SegmentOptionCommand::PppoePass { wan, lan } => found.push(SegmentOption::PppoePass {
            wan: name(&wan)?,
            lan: name(&lan)?,
        }),
        SegmentOptionCommand::RemovePppoePass => found.push(SegmentOption::RemovePppoePass),
        SegmentOptionCommand::Ipv6Subnet {
            name: subnet_name,
            interface,
            mode,
            prefix_length,
            delegate,
            number,
        } => {
            let mut subnet = Ipv6Subnet::new(name(&subnet_name)?, name(&interface)?);
            subnet.mode = mode.map(|chosen| match chosen {
                Ipv6ModeChoice::Slaac => Ipv6Mode::Slaac,
                Ipv6ModeChoice::Dhcp => Ipv6Mode::Dhcp,
            });
            subnet.prefix_length = prefix_length;
            subnet.delegate = delegate;
            subnet.number = number;
            found.push(SegmentOption::Ipv6Subnet(subnet));
        }
        SegmentOptionCommand::RemoveIpv6Subnet { name: subnet_name } => {
            found.push(SegmentOption::RemoveIpv6Subnet {
                name: name(&subnet_name)?,
            });
        }
        SegmentOptionCommand::Options
        | SegmentOptionCommand::SpeedLimit {
            interface: _,
            rate: _,
            upstream: _,
            schedule: _,
        }
        | SegmentOptionCommand::RemoveSpeedLimit { interface: _ } => {}
    }
    Ok(found)
}

/// The failure of an option change: the error that stopped it under its exit code, with the
/// sentence that says what it left on the router.
fn failure(error: OptionError) -> Failure {
    let left = error.left().map(|(key, subnet)| (key, subnet.to_owned()));
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some((key, subnet)) => Failure::message(failure.exit(), key, &[("name", &subnet)]),
        None => failure,
    }
}

/// Plans the speed-limit command `command` at the risk of the segment's interface.
///
/// # Errors
///
/// Returns the command's failure with its exit code: a rate outside the range, a limit the
/// router does not list for a removal.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_speed(session: &Session<'_>, command: SegmentOptionCommand) -> Outcome<ChangeOp> {
    let router = session.router();
    Ok(match command {
        SegmentOptionCommand::SpeedLimit {
            interface,
            rate,
            upstream,
            schedule,
        } => {
            let segment = name(&interface)?;
            let mut shape = Shape::new(SpeedLimit::new(rate)?);
            if let Some(upload) = upstream {
                shape = shape.with_upstream(SpeedLimit::new(upload)?);
            }
            if let Some(schedule_name) = schedule {
                shape = shape.with_schedule(name(&schedule_name)?);
            }
            traffic_shape::plan_segment(router, &SegmentLimit::new(segment, shape)).await?
        }
        SegmentOptionCommand::RemoveSpeedLimit { interface } => {
            traffic_shape::plan_remove_segment(router, &name(&interface)?).await?
        }
        SegmentOptionCommand::Options
        | SegmentOptionCommand::Mdns {
            relay: _,
            enforce: _,
        }
        | SegmentOptionCommand::IgmpProxy {
            fast_leave: _,
            igmp_version: _,
        }
        | SegmentOptionCommand::IgmpRole {
            interface: _,
            role: _,
            state: _,
        }
        | SegmentOptionCommand::PppoePass { wan: _, lan: _ }
        | SegmentOptionCommand::RemovePppoePass
        | SegmentOptionCommand::Ipv6Subnet {
            name: _,
            interface: _,
            mode: _,
            prefix_length: _,
            delegate: _,
            number: _,
        }
        | SegmentOptionCommand::RemoveIpv6Subnet { name: _ } => {
            return Err(DomainError::InvalidResponse.into());
        }
    })
}

/// Runs one of the option commands of `segments`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn run(session: &Session<'_>, command: SegmentOptionCommand) -> Outcome {
    let router = session.router();
    if matches!(command, SegmentOptionCommand::Options) {
        return session.show(&options::read_options(router).await?);
    }
    if matches!(
        command,
        SegmentOptionCommand::SpeedLimit {
            interface: _,
            rate: _,
            upstream: _,
            schedule: _,
        } | SegmentOptionCommand::RemoveSpeedLimit { interface: _ }
    ) {
        let operation = plan_speed(session, command).await?;
        return session
            .change(Gate::of(&operation), async |changes, _context| {
                Ok(applied(
                    traffic_shape::apply(changes, &operation).await?.unsaved,
                ))
            })
            .await;
    }
    let wanted = changes(command)?;
    let mut operations = Vec::new();
    for option in &wanted {
        operations.push(options::plan_option(router, option).await?);
    }
    let Some(first) = operations.first() else {
        return Err(DomainError::InvalidResponse.into());
    };
    session
        .change(Gate::of(first), async |changes, context| {
            let mut unsaved = false;
            for option in &wanted {
                unsaved = options::apply(changes, context, option)
                    .await
                    .map_err(failure)?
                    .unsaved;
            }
            Ok(applied(unsaved))
        })
        .await
}
