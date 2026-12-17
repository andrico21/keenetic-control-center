//! The monitoring reads of `kcc_wifi_read` and `kcc_clients_read`.
//!
//! They are a radio's channels, utilisation and spectrum, the Wi-Fi uplink stations and their
//! WPS status, and the clients' traffic charts. Every
//! argument goes to the domain, which validates it (the radio is listed in its exact spelling,
//! the attribute, detail and channel go through the catalog) before a request is sent, like the
//! Web and the CLI.

use kcc_domain::{
    RouterCtx, clients,
    clients::traffic,
    diagnostics, monitor as capture,
    series::Window,
    wifi::{monitor, uplink},
};
use serde_json::Value;

use super::read::{ReadInput, json, name};
use crate::McpFailure;

/// The attribute and detail the call names; an absent attribute is refused.
///
/// # Errors
///
/// Returns [`McpFailure::InvalidArguments`] when the call names no attribute.
fn window(input: &ReadInput) -> Result<Window<'_>, McpFailure> {
    let attribute = input.attribute().ok_or(McpFailure::InvalidArguments)?;
    Ok(Window::new(attribute, input.detail()))
}

/// The Wi-Fi monitor reads: `channels`, `channel_utilization` and `spectrum`, and the uplink
/// reads `uplinks` and `uplink_wps`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn wifi(ctx: &RouterCtx, input: &ReadInput) -> Result<Value, McpFailure> {
    if input.op() == "uplinks" {
        return json(uplink::read(ctx).await);
    }
    let radio = name(input)?;
    match input.op() {
        "uplink_wps" => json(uplink::wps_status(ctx, radio.as_str()).await),
        "channels" => json(monitor::read_channels(ctx, radio.as_str()).await),
        "channel_utilization" => {
            json(monitor::read_utilization(ctx, radio.as_str(), window(input)?).await)
        }
        _ => {
            let channel = input.channel().ok_or(McpFailure::InvalidArguments)?;
            json(monitor::read_spectrum(ctx, (radio.as_str(), channel), window(input)?).await)
        }
    }
}

/// The clients reads: the list, and the traffic reads `traffic_summary`, `traffic_chart` and
/// `traffic_series`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn clients(ctx: &RouterCtx, input: &ReadInput) -> Result<Value, McpFailure> {
    match input.op() {
        "traffic_summary" => json(traffic::read_summary(ctx, window(input)?, input.count()).await),
        "traffic_chart" => json(traffic::read_chart(ctx).await),
        "traffic_series" => {
            let mac = input.mac().ok_or(McpFailure::InvalidArguments)?;
            json(traffic::read_series(ctx, mac, window(input)?).await)
        }
        _ => json(clients::read_clients(ctx).await),
    }
}

/// The reads of the diagnostics tool: the log, then the packet capture, the cable result and
/// the self-test.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn diagnostics(ctx: &RouterCtx, input: &ReadInput) -> Result<Value, McpFailure> {
    match input.op() {
        "system_log" => {
            json(diagnostics::read_log(&ctx.client, input.max_lines().unwrap_or(100)).await)
        }
        "rules" => json(capture::read::rules(ctx).await),
        "status" => json(capture::read::status(ctx).await),
        "cable_result" => json(capture::read::cable_result(ctx, name(input)?.as_str()).await),
        _ => json(capture::read::self_test(ctx).await),
    }
}
