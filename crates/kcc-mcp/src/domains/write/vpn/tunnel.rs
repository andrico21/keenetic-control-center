//! The tunnel connection operations of `kcc_vpn_clients_write`: adding a PPTP, L2TP, SSTP, IPIP,
//! GRE, `EoIP` or IPv6-in-IPv4 connection, removing one, and bringing one up or down.
//!
//! Every value is checked by the domain planner the Web and the command line use; this file only
//! parses the words of an operation.

use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::{
    self,
    tunnel::{self, TunnelKind, TunnelSwitch, add::TunnelAddError, spec::TunnelSpec},
};
use serde_json::Value;

use super::VpnInput;
use crate::{
    KccMcp, McpFailure,
    domains::write::common::{Opened, applied, apply, apply_cli, needed, secret, text},
    support::errors::{map_domain, map_workflow},
};

/// The operations that act on a tunnel connection.
pub(super) const TUNNEL_OPS: &[&str] = &["tunnel_add", "tunnel_remove", "tunnel_switch"];

/// The failure of a connection addition: the error that stopped it, and what it left on the
/// router.
fn add_failure(name: &str, error: TunnelAddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// The connection `input` describes.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument.
fn spec(input: &mut VpnInput) -> Result<TunnelSpec, McpFailure> {
    let kind =
        TunnelKind::from_word(text(input.kind.as_deref())?).ok_or(McpFailure::InvalidArguments)?;
    let mut spec = TunnelSpec::new(
        kind,
        text(input.name.as_deref())?.to_owned(),
        secret(input.peer.take())?,
    );
    spec.description.clone_from(&input.description);
    spec.login.clone_from(&input.login);
    spec.password = input.secret.take();
    spec.source.clone_from(&input.source);
    spec.via.clone_from(&input.via);
    spec.eoip_id = input.number;
    spec.address = match (input.address.as_deref(), input.mask.as_deref()) {
        (Some(address), Some(mask)) => Some((address.to_owned(), mask.to_owned())),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => return Err(McpFailure::InvalidArguments),
    };
    spec.enabled = input.enabled.unwrap_or(false);
    Ok(spec)
}

/// Runs one tunnel connection operation.
///
/// An addition is built and verified before it is brought up and removed again when a change
/// fails; a removal or a switch is read back against the connection and its neighbours.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: dropped between the changes of an addition, the router keeps what was sent
// and the removal never runs.
pub(super) async fn run(
    server: &KccMcp,
    opened: &Opened,
    mut input: VpnInput,
) -> Result<Value, McpFailure> {
    let confirm = input.confirm;
    match input.op.as_str() {
        "tunnel_add" => {
            let spec = spec(&mut input)?;
            let operation = tunnel::plan_add(&opened.2, &spec)
                .await
                .map_err(map_domain)?;
            let result = apply(
                server,
                opened,
                (&operation, confirm, async |changes| {
                    tunnel::apply_add(changes, &opened.2, &spec)
                        .await
                        .map_err(|error| add_failure(&spec.id, error))
                }),
            )
            .await?;
            Ok(applied(result.unsaved, &result.audit))
        }
        "tunnel_remove" => {
            let name = text(input.name.as_deref())?;
            let planned = tunnel::plan_remove(&opened.2, name).await;
            apply_cli(
                server,
                opened,
                (planned, confirm, vpn_clients::change_request),
            )
            .await
        }
        _ => {
            let name = text(input.name.as_deref())?;
            let switch = if needed(input.enabled)? {
                TunnelSwitch::Up
            } else {
                TunnelSwitch::Down
            };
            let planned = tunnel::plan_switch(&opened.2, name, switch).await;
            apply_cli(
                server,
                opened,
                (planned, confirm, vpn_clients::change_request),
            )
            .await
        }
    }
}
