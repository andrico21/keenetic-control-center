//! The Wi-Fi uplink operations of `kcc_wifi_write`: connect a station to a provider's access
//! point, forget the connection, and start a WPS exchange.

use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::uplink::{
    self, WpsDirection,
    add::UplinkAddError,
    spec::{UplinkSecurity, UplinkSpec},
};
use kcc_rci::ObjectName;
use serde_json::Value;

use super::{
    super::common::{Opened, applied, apply, apply_cli, text},
    WifiInput,
};
use crate::{
    McpFailure,
    support::errors::{map_domain, map_workflow},
};

/// Whether `op` is one of the uplink operations.
pub(super) fn handles(op: &str) -> bool {
    op.starts_with("uplink_")
}

/// The security of a connection: `wpa2` (also when none is given), `wpa3`, `owe` or `open`.
///
/// # Errors
///
/// Returns an `McpFailure` for any other word.
fn security(mode: Option<&str>) -> Result<UplinkSecurity, McpFailure> {
    mode.map_or(Ok(UplinkSecurity::Wpa2), |word| {
        UplinkSecurity::from_word(word).ok_or(McpFailure::InvalidArguments)
    })
}

/// The failure of a connection: the error that stopped it, and what it left on the router.
fn connect_failure(station: &ObjectName, error: UplinkAddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: station.as_str().to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Runs one uplink operation on the station `station`.
///
/// The plan decides the permission and confirmation, and a connection builds the station,
/// verifies it and brings it up, clearing it again when that fails.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument, the refusal or the failure
/// to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
pub(super) async fn run(
    server: &crate::KccMcp,
    opened: &Opened,
    station: &ObjectName,
    input: WifiInput,
) -> Result<Value, McpFailure> {
    let confirm = input.confirm;
    let router = &opened.2;
    match input.op.as_str() {
        "uplink_connect" => {
            let mut spec = UplinkSpec::new(
                station.clone(),
                text(input.value.as_deref())?.to_owned(),
                security(input.mode.as_deref())?,
            );
            spec.password = input.secret;
            spec.description = input.provider;
            let operation = uplink::plan_connect(router, &spec)
                .await
                .map_err(map_domain)?;
            let result = apply(
                server,
                opened,
                (&operation, confirm, async |changes| {
                    uplink::apply_connect(changes, router, &spec)
                        .await
                        .map_err(|error| connect_failure(station, error))
                }),
            )
            .await?;
            Ok(applied(result.unsaved, &result.audit))
        }
        "uplink_forget" => {
            let planned = uplink::plan_forget(router, station.as_str()).await;
            apply_cli(
                server,
                opened,
                (planned, confirm, |operation| {
                    uplink::change_request(operation, station.as_str())
                }),
            )
            .await
        }
        "uplink_wps" => {
            let direction = input
                .mode
                .as_deref()
                .map_or(Ok(WpsDirection::Receive), |word| {
                    WpsDirection::from_word(word).ok_or(McpFailure::InvalidArguments)
                })?;
            let planned = uplink::plan_wps(router, station.as_str(), direction).await;
            apply_cli(
                server,
                opened,
                (planned, confirm, |operation| {
                    uplink::change_request(operation, station.as_str())
                }),
            )
            .await
        }
        _ => Err(McpFailure::InvalidArguments),
    }
}
