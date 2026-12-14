//! Tunnel connection commands: the list, an addition built and verified before it is brought
//! up, a removal, and bringing a connection up or down.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_domain::vpn_clients::{
    self,
    tunnel::{self, TunnelKind, TunnelSwitch, add::TunnelAddError, spec::TunnelSpec},
};
use secrecy::SecretString;

use super::{
    args_dom_tunnel::{TunnelCommand, TunnelKindChoice},
    change::{Gate, applied},
    context::Ctx,
    dom_net::new_secret,
    domains::Session,
    exit::{Failure, Outcome},
};

impl TunnelKindChoice {
    /// The domain's kind.
    const fn kind(self) -> TunnelKind {
        match self {
            Self::Pptp => TunnelKind::Pptp,
            Self::L2tp => TunnelKind::L2tp,
            Self::Sstp => TunnelKind::Sstp,
            Self::Ipip => TunnelKind::Ipip,
            Self::Gre => TunnelKind::Gre,
            Self::Eoip => TunnelKind::Eoip,
            Self::Ipv6in4 => TunnelKind::Ipv6In4,
        }
    }
}

/// The failure of a connection addition: the error that stopped it, under its exit code, and
/// what it left on the router.
fn add_failure(name: &str, error: TunnelAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// Runs a tunnel connection command on the router of the configured profile.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn tunnel(ctx: &Ctx, command: TunnelCommand) -> Outcome {
    match command {
        TunnelCommand::List => {
            let session = Session::open(ctx, Permission::Read).await?;
            session.show(&tunnel::read(session.router()).await?)
        }
        TunnelCommand::Add {
            kind,
            name,
            peer,
            login,
            description,
            via,
            source,
            address,
            mask,
            eoip_id,
            up,
        } => {
            let session = Session::open(ctx, Permission::Write).await?;
            let wanted = kind.kind();
            let mut spec = TunnelSpec::new(wanted, name.clone(), SecretString::from(peer));
            spec.password = wanted
                .is_ppp()
                .then(|| new_secret(ctx, &name))
                .transpose()?;
            spec.login = login;
            spec.description = description;
            spec.via = via;
            spec.source = source;
            spec.address = address.zip(mask);
            spec.eoip_id = eoip_id;
            spec.enabled = up;
            let operation = tunnel::plan_add(session.router(), &spec).await?;
            session
                .change(Gate::of(&operation), async |changes, context| {
                    let result = tunnel::apply_add(changes, context, &spec)
                        .await
                        .map_err(|error| add_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await
        }
        TunnelCommand::Remove { name } => {
            let session = Session::open(ctx, Permission::Write).await?;
            let operation = tunnel::plan_remove(session.router(), &name).await?;
            session
                .cli(&operation, vpn_clients::change_request(&operation)?)
                .await
        }
        TunnelCommand::Enable { name, state } => {
            let session = Session::open(ctx, Permission::Write).await?;
            let switch = if state.enabled() {
                TunnelSwitch::Up
            } else {
                TunnelSwitch::Down
            };
            let operation = tunnel::plan_switch(session.router(), &name, switch).await?;
            session
                .cli(&operation, vpn_clients::change_request(&operation)?)
                .await
        }
    }
}
