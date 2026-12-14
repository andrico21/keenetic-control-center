//! IPv6 firewall and pinhole commands.

use kcc_app::permissions::Permission;
use kcc_domain::{
    DomainError, RouterCtx,
    firewall::{
        ipv6::{
            change as firewall_change,
            model::{Endpoint, Ports, Protocol, Rule},
            read as firewall_read,
        },
        model::{Action, Direction},
        upnp_pinhole,
    },
    nat::pinhole::{
        change as pinhole_change,
        model::{Pinhole, Protocol as PinholeProtocol},
        read as pinhole_read,
    },
};

use super::{
    args_dom_admin::{AclDirection, VerdictChoice},
    args_dom_ipv6::{
        Ipv6BindArgs, Ipv6Command, Ipv6NatCommand, Ipv6ProtocolChoice, Ipv6RuleArgs, PinholeArgs,
        PinholeProtocolChoice,
    },
    domains::Session,
    exit::Outcome,
};

/// The permission an IPv6 firewall command needs.
pub(crate) const fn permission(command: &Ipv6Command) -> Permission {
    match command {
        Ipv6Command::Lists | Ipv6Command::UpnpPinholes => Permission::Read,
        Ipv6Command::Rule(_) | Ipv6Command::Bind(_) => Permission::Write,
    }
}

/// The permission an IPv6 pinhole command needs.
pub(crate) const fn nat_permission(command: &Ipv6NatCommand) -> Permission {
    match command {
        Ipv6NatCommand::Pinholes => Permission::Read,
        Ipv6NatCommand::Pinhole(_) => Permission::Write,
    }
}

/// Runs an IPv6 `firewall` command on the open `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn firewall(session: &Session<'_>, command: Ipv6Command) -> Outcome {
    let router = session.router();
    let operation = match command {
        Ipv6Command::Lists => {
            return session.show(&firewall_read::listing(router).await?.to_value());
        }
        Ipv6Command::UpnpPinholes => return session.show(&upnp_pinhole::read(router).await?),
        Ipv6Command::Rule(args) => {
            let rule = rule(&args)?;
            if args.remove {
                firewall_change::plan_remove_rule(router, &args.acl, &rule).await?
            } else {
                firewall_change::plan_add_rule(router, &args.acl, &rule).await?
            }
        }
        Ipv6Command::Bind(args) => bind(router, &args).await?,
    };
    session
        .cli(&operation, firewall_change::request(&operation)?)
        .await
}

/// Runs an IPv6 `nat` command on the open `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn pinholes(session: &Session<'_>, command: Ipv6NatCommand) -> Outcome {
    let router = session.router();
    let operation = match command {
        Ipv6NatCommand::Pinholes => return session.show(&pinhole_read::rows(router).await?),
        Ipv6NatCommand::Pinhole(args) => {
            let found = pinhole(&args)?;
            if args.remove {
                pinhole_change::plan_remove(router, &found).await?
            } else {
                pinhole_change::plan_add(router, &found).await?
            }
        }
    };
    session
        .cli(&operation, pinhole_change::request(&operation)?)
        .await
}

/// The plan of binding or unbinding the list of `args`.
///
/// # Errors
///
/// Returns the planner's refusal.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn bind(
    router: &RouterCtx,
    args: &Ipv6BindArgs,
) -> Result<kcc_domain::ChangeOp, DomainError> {
    let direction = match args.direction {
        AclDirection::In => Direction::In,
        AclDirection::Out => Direction::Out,
    };
    if args.remove {
        firewall_change::plan_unbind(router, &args.interface, &args.acl, direction).await
    } else {
        firewall_change::plan_bind(router, &args.interface, &args.acl, direction).await
    }
}

/// The ports of one rule side: none, one, or a range from `first` to `last`.
///
/// # Errors
///
/// Returns a refusal for a port the domain refuses or a range end without a start.
fn ports(field: &str, first: Option<u16>, last: Option<u16>) -> Result<Ports, DomainError> {
    match (first, last) {
        (None, None) => Ok(Ports::Any),
        (Some(start), end) => Ports::new(field, start, end),
        (None, Some(_)) => Ports::new(field, 0, last),
    }
}

/// The rule of the command line.
///
/// # Errors
///
/// Returns the domain's refusal of an address or port.
fn rule(args: &Ipv6RuleArgs) -> Result<Rule, DomainError> {
    let protocol = match args.protocol {
        Ipv6ProtocolChoice::Tcp => Protocol::Tcp,
        Ipv6ProtocolChoice::Udp => Protocol::Udp,
        Ipv6ProtocolChoice::Icmp => Protocol::Icmp,
        Ipv6ProtocolChoice::Ipv6 => Protocol::Ipv6,
        Ipv6ProtocolChoice::Esp => Protocol::Esp,
        Ipv6ProtocolChoice::Ahp => Protocol::Ahp,
        Ipv6ProtocolChoice::Pcp => Protocol::Pcp,
        Ipv6ProtocolChoice::Sctp => Protocol::Sctp,
    };
    let action = match args.action {
        VerdictChoice::Permit => Action::Permit,
        VerdictChoice::Deny => Action::Deny,
    };
    Rule::new(
        (action, protocol),
        (
            Endpoint::parse("source", &args.source)?,
            ports("source-port", args.source_port, None)?,
        ),
        (
            Endpoint::parse("destination", &args.destination)?,
            ports("destination-port", args.port, args.end_port)?,
        ),
    )
}

/// The pinhole of the command line.
///
/// # Errors
///
/// Returns the domain's refusal of the address or the ports.
fn pinhole(args: &PinholeArgs) -> Result<Pinhole, DomainError> {
    let mut found = Pinhole::new(&args.mac)?;
    if let Some(interface) = &args.interface {
        found = found.on_interface(interface);
    }
    if let Some(choice) = args.protocol {
        found = found.with_protocol(match choice {
            PinholeProtocolChoice::Tcp => PinholeProtocol::Tcp,
            PinholeProtocolChoice::Udp => PinholeProtocol::Udp,
            PinholeProtocolChoice::Tcpudp => PinholeProtocol::TcpUdp,
            PinholeProtocolChoice::Icmp6 => PinholeProtocol::Icmp6,
        });
    }
    match (args.port, args.end_port) {
        (Some(first), last) => found.with_ports(first, last),
        (None, None) => Ok(found),
        (None, Some(_)) => found.with_ports(0, args.end_port),
    }
}
