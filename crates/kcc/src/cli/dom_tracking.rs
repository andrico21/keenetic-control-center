//! VRRP tracking commands.

use kcc_domain::routing::tracking::{apply::apply, model::VrrpTrack, plan, read::tracking as read};

use super::{
    args_domains_net::TrackingCommand,
    change::{Gate, applied},
    domains::Session,
    exit::Outcome,
};

/// Runs a `routes tracking` command on `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn tracking(session: &Session<'_>, command: TrackingCommand) -> Outcome {
    let router = session.router();
    let operation = match command {
        TrackingCommand::List => return session.show(&read(router).await?),
        TrackingCommand::IpRouting {
            id,
            interface,
            remove,
        } => {
            if remove {
                plan::remove(router, &id).await?
            } else {
                let watched = interface.as_deref().unwrap_or_default();
                plan::add_ip_routing(router, &id, watched).await?
            }
        }
        TrackingCommand::ListBoolean {
            id,
            composition,
            remove,
        } => {
            if remove {
                plan::remove(router, &id).await?
            } else {
                let combined = composition.as_deref().unwrap_or_default();
                plan::add_list_boolean(router, &id, combined).await?
            }
        }
        TrackingCommand::Attach {
            id,
            interface,
            group,
            decrement,
        } => plan::attach(router, &VrrpTrack::new(&interface, group, &id, decrement)).await?,
        TrackingCommand::Detach {
            id,
            interface,
            group,
        } => plan::detach(router, &interface, group, &id).await?,
    };
    session
        .change(Gate::of(&operation), async |changes, context| {
            Ok(applied(apply(changes, context, &operation).await?.unsaved))
        })
        .await
}
