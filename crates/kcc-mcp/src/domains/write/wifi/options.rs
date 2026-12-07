//! The radio options and Wi-Fi network operations of `kcc_wifi_write`.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    wifi::{
        self, MobilityDomain, NetworkSwitch, RadioSwitch,
        network_add::NetworkAddError,
        network_plan::{
            apply_network_add, plan_network_add, plan_network_ft_key, plan_network_mobility_domain,
            plan_network_remove, plan_network_switch,
        },
        network_spec::{NetworkEncryption, NetworkSpec},
    },
};
use kcc_rci::ObjectName;
use serde_json::Value;

use super::{
    super::common::{Opened, applied, apply, needed, object, secret, text},
    WifiInput,
};
use crate::{
    McpFailure,
    support::errors::{map_domain, map_workflow},
};

/// Whether `op` is one of the radio option or network operations.
pub(super) fn handles(op: &str) -> bool {
    op == "standard"
        || op.starts_with("network_")
        || RadioSwitch::ALL
            .iter()
            .any(|switch| switch.operation() == op)
}

/// The security of a new network: `wpa2` (also when none is given) or `wpa3`.
///
/// # Errors
///
/// Returns an `McpFailure` for any other word.
fn encryption(mode: Option<&str>) -> Result<NetworkEncryption, McpFailure> {
    match mode {
        Some("wpa2") | None => Ok(NetworkEncryption::Wpa2),
        Some("wpa3") => Ok(NetworkEncryption::Wpa3),
        Some(_) => Err(McpFailure::InvalidArguments),
    }
}

/// Plans one radio option or network operation; `name` is the radio or the network id.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; the inner result is the
/// planner's own.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn plan(
    ctx: &RouterCtx,
    name: &ObjectName,
    input: WifiInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let op = input.op.as_str();
    if let Some(switch) = RadioSwitch::ALL
        .into_iter()
        .find(|switch| switch.operation() == op)
    {
        let enabled = needed(input.enabled)?;
        return Ok(wifi::radio_options::plan_radio_switch(ctx, name, switch, enabled).await);
    }
    if let Some(switch) = NetworkSwitch::ALL
        .into_iter()
        .find(|switch| switch.operation() == op)
    {
        let enabled = needed(input.enabled)?;
        return Ok(plan_network_switch(ctx, name, switch, enabled).await);
    }
    Ok(match op {
        "standard" => {
            wifi::radio_options::plan_radio_standard(ctx, name, text(input.value.as_deref())?).await
        }
        "network_ft_mdid" => {
            let domain = match input.enabled {
                Some(false) => None,
                Some(true) | None => Some(
                    MobilityDomain::parse(text(input.value.as_deref())?)
                        .ok_or(McpFailure::InvalidArguments)?,
                ),
            };
            plan_network_mobility_domain(ctx, name, domain.as_ref()).await
        }
        "network_ft_key" => {
            let key = match input.enabled {
                Some(false) => None,
                Some(true) | None => Some(secret(input.secret)?),
            };
            plan_network_ft_key(ctx, name, key).await
        }
        "network_remove" => plan_network_remove(ctx, name).await,
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// The failure of a network addition: the error that stopped it, and what it left on the
/// router.
fn add_failure(name: &ObjectName, error: NetworkAddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.as_str().to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Adds the network `name`: the plan decides the permission and confirmation, and the
/// change builds the network, verifies it and enables it, removing it again when that fails.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument, the refusal or the failure
/// to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn add(
    server: &crate::KccMcp,
    opened: &Opened,
    name: &ObjectName,
    input: WifiInput,
) -> Result<Value, McpFailure> {
    let confirm = input.confirm;
    let spec = NetworkSpec::new(
        name.clone(),
        text(input.value.as_deref())?.to_owned(),
        secret(input.secret)?,
        object(input.segment.as_deref())?,
        encryption(input.mode.as_deref())?,
    );
    let operation = plan_network_add(&opened.2, &spec)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            apply_network_add(changes, &opened.2, &spec)
                .await
                .map_err(|error| add_failure(name, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
