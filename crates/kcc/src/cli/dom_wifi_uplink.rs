//! Wi-Fi uplink commands: the stations, a connection built and verified before it is brought
//! up, forgetting it, and the WPS exchange.

use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::uplink::{self, add::UplinkAddError, spec::UplinkSpec};

use super::{
    args_dom_uplink::WifiUplinkCommand,
    change::{Gate, applied},
    context::Ctx,
    dom_net::new_secret,
    dom_wire::object,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The failure of a connection: the error that stopped it, under its exit code, and what it
/// left on the router.
fn add_failure(station: &str, error: UplinkAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", station)]),
        None => failure,
    }
}

/// Runs a `wifi uplink` command on the router of `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn uplink(
    ctx: &Ctx,
    session: &Session<'_>,
    command: WifiUplinkCommand,
) -> Outcome {
    let router = session.router();
    let (station, operation) = match command {
        WifiUplinkCommand::List => return session.show(&uplink::read(router).await?),
        WifiUplinkCommand::WpsStatus { station } => {
            return session.show(&uplink::wps_status(router, &station).await?);
        }
        WifiUplinkCommand::Connect {
            station,
            ssid,
            security,
            provider,
        } => {
            let chosen = security.security();
            let mut spec = UplinkSpec::new(object(&station)?, ssid, chosen);
            spec.description = provider;
            if chosen.has_password() {
                spec.password = Some(new_secret(ctx, &station)?);
            }
            let operation = uplink::plan_connect(router, &spec).await?;
            return session
                .change(Gate::of(&operation), async |changes, context| {
                    let result = uplink::apply_connect(changes, context, &spec)
                        .await
                        .map_err(|error| add_failure(&station, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        WifiUplinkCommand::Forget { station } => {
            let operation = uplink::plan_forget(router, &station).await?;
            (station, operation)
        }
        WifiUplinkCommand::Wps { station, direction } => {
            let operation = uplink::plan_wps(router, &station, direction.direction()).await?;
            (station, operation)
        }
    };
    session
        .cli(&operation, uplink::change_request(&operation, &station)?)
        .await
}
