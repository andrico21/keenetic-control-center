//! Wi-Fi network commands: the groups of the router's Wi-Fi system.

use kcc_domain::wifi::{
    self, MobilityDomain,
    network_plan::{
        plan_network_add, plan_network_ft_key, plan_network_mobility_domain, plan_network_remove,
        plan_network_switch,
    },
    network_spec::NetworkSpec,
    networks::read,
};
use kcc_i18n::keys;

use super::{
    args_dom_wifi::WifiNetworkCommand,
    context::Ctx,
    dom_net::new_secret,
    dom_wire::object,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// Runs a `wifi network` command on the router of `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn network(
    ctx: &Ctx,
    session: &Session<'_>,
    command: WifiNetworkCommand,
) -> Outcome {
    let router = session.router();
    let (id, operation) = match command {
        WifiNetworkCommand::List => return session.show(&read(router).await?),
        WifiNetworkCommand::Option {
            network,
            option,
            state,
        } => {
            let id = object(&network)?;
            let operation =
                plan_network_switch(router, &id, option.switch(), state.enabled()).await?;
            (id, operation)
        }
        WifiNetworkCommand::MobilityDomain {
            network,
            domain,
            clear,
        } => {
            let id = object(&network)?;
            let parsed = match (domain.as_deref(), clear) {
                (_, true) => None,
                (Some(text), false) => Some(MobilityDomain::parse(text).ok_or_else(|| {
                    Failure::message(Exit::Validation, keys::CLI_WIFI_MDID_INVALID, &[])
                })?),
                (None, false) => {
                    return Err(Failure::message(
                        Exit::Validation,
                        keys::CLI_WIFI_MDID_INVALID,
                        &[],
                    ));
                }
            };
            let operation = plan_network_mobility_domain(router, &id, parsed.as_ref()).await?;
            (id, operation)
        }
        WifiNetworkCommand::FtKey { network, clear } => {
            let id = object(&network)?;
            let key = if clear {
                None
            } else {
                Some(new_secret(ctx, &network)?)
            };
            let operation = plan_network_ft_key(router, &id, key).await?;
            (id, operation)
        }
        WifiNetworkCommand::Add {
            network,
            ssid,
            segment,
            encryption,
        } => {
            let id = object(&network)?;
            let spec = NetworkSpec::new(
                id.clone(),
                ssid,
                new_secret(ctx, &network)?,
                object(&segment)?,
                encryption.encryption(),
            );
            let operation = plan_network_add(router, &spec).await?;
            (id, operation)
        }
        WifiNetworkCommand::Remove { network } => {
            let id = object(&network)?;
            let operation = plan_network_remove(router, &id).await?;
            (id, operation)
        }
    };
    session
        .cli(&operation, wifi::change_request(&id, &operation)?)
        .await
}
