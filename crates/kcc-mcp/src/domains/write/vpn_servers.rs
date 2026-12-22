//! `kcc_vpn_servers_write`.

use kcc_domain::vpn_servers::{
    self, VpnServerChange, VpnServerService, secrets as server_secrets,
    wireguard::{PeerRouting, WireGuardServerChange},
};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

use super::common::{
    applied, apply_cli, apply_registered, check_op, needed, object, open, own_logins, secret, text,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_workflow, route::parse},
};

/// VPN server operations.
pub(super) const OPS: &[&str] = &[
    "vpn_service",
    "sstp_service",
    "ipsec_service",
    "openconnect_service",
    "vpn_interface",
    "vpn_pool",
    "sstp_interface",
    "sstp_pool",
    "wireguard_interface",
    "wireguard_listen_port",
    "wireguard_peer_routing",
    "openconnect_interface",
    "openconnect_pool",
    "ipsec_virtual_ip",
    "ike_psk",
    "password",
];

/// Arguments of `kcc_vpn_servers_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct VpnServerInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management operation.
    #[serde(default)]
    confirm: bool,
    /// Server interface, crypto map, IKE key, or user name. The WireGuard server interface of
    /// `wireguard_listen_port` and `wireguard_peer_routing`.
    #[serde(default)]
    name: Option<String>,
    /// Flag for service and enable operations.
    #[serde(default)]
    enabled: Option<bool>,
    /// Pool size, or the listen port of `wireguard_listen_port`.
    #[serde(default)]
    number: Option<u16>,
    /// First pool address, or the peer's whole public key of `wireguard_peer_routing`.
    #[serde(default)]
    value: Option<String>,
    /// Routing mode of `wireguard_peer_routing`: `all_traffic` or `local_and_custom`.
    #[serde(default)]
    routing: Option<String>,
    /// IKE pre-shared key or user password; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
}

/// Builds the curated VPN server change of `input`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn server_change(input: &VpnServerInput) -> Result<VpnServerChange, McpFailure> {
    let name = || text(input.name.as_deref()).map(str::to_owned);
    let begin_address = || text(input.value.as_deref()).map(str::to_owned);
    let service = |service| -> Result<VpnServerChange, McpFailure> {
        Ok(VpnServerChange::Service {
            service,
            enabled: needed(input.enabled)?,
        })
    };
    Ok(match input.op.as_str() {
        "vpn_service" => service(VpnServerService::Vpn)?,
        "sstp_service" => service(VpnServerService::Sstp)?,
        "ipsec_service" => service(VpnServerService::Ipsec)?,
        "openconnect_service" => service(VpnServerService::OpenConnect)?,
        "vpn_interface" => VpnServerChange::VpnInterface { interface: name()? },
        "vpn_pool" => VpnServerChange::VpnPool {
            begin: begin_address()?,
            size: input.number,
        },
        "sstp_interface" => VpnServerChange::SstpInterface { interface: name()? },
        "sstp_pool" => VpnServerChange::SstpPool {
            begin: begin_address()?,
            size: input.number,
        },
        "wireguard_interface" => VpnServerChange::WireGuardInterface {
            interface: name()?,
            enabled: needed(input.enabled)?,
        },
        "openconnect_interface" => VpnServerChange::OpenConnectInterface { interface: name()? },
        "openconnect_pool" => VpnServerChange::OpenConnectPool {
            begin: begin_address()?,
            size: input.number,
        },
        _ => VpnServerChange::IpsecVirtualIp {
            name: name()?,
            enabled: needed(input.enabled)?,
        },
    })
}

/// Builds the WireGuard server change of `input`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn wireguard_change(input: &VpnServerInput) -> Result<WireGuardServerChange, McpFailure> {
    let interface = text(input.name.as_deref())?.to_owned();
    if input.op == "wireguard_listen_port" {
        return Ok(WireGuardServerChange::ListenPort {
            interface,
            port: input.number.ok_or(McpFailure::InvalidArguments)?,
        });
    }
    let routing = match input.routing.as_deref() {
        Some("all_traffic") => PeerRouting::AllTraffic,
        Some("local_and_custom") => PeerRouting::LocalAndCustom,
        _ => return Err(McpFailure::InvalidArguments),
    };
    Ok(WireGuardServerChange::PeerRouting {
        interface,
        public_key: text(input.value.as_deref())?.to_owned(),
        routing,
    })
}

/// Runs one VPN server write; credential operations use the secret-safe paths.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn servers(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: VpnServerInput = parse(arguments)?;
    check_op(OPS, &input.op)?;
    let opened = open(
        server,
        Area::VpnServers,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    match input.op.as_str() {
        "ike_psk" => {
            let name = object(input.name.as_deref())?;
            let value = secret(input.secret)?;
            let result = apply_registered(
                server,
                &opened,
                (
                    Area::VpnServers,
                    &input.op,
                    input.confirm,
                    async |changes| {
                        server_secrets::apply_ike_psk(changes, &opened.2, name, value)
                            .await
                            .map_err(map_workflow)
                    },
                ),
            )
            .await?;
            Ok(applied(result.unsaved, &result.audit))
        }
        "password" => {
            let user = object(input.name.as_deref())?;
            let own = own_logins(server, opened.1.as_str())?;
            let planned =
                server_secrets::plan_password(&opened.2, &user, &own, secret(input.secret)?);
            apply_cli(
                server,
                &opened,
                (planned, input.confirm, server_secrets::password_request),
            )
            .await
        }
        "wireguard_listen_port" | "wireguard_peer_routing" => {
            let planned = vpn_servers::plan_wireguard(&opened.2, &wireguard_change(&input)?).await;
            apply_cli(
                server,
                &opened,
                (planned, input.confirm, vpn_servers::change_request),
            )
            .await
        }
        _ => {
            let planned = vpn_servers::plan_change(&opened.2, &server_change(&input)?);
            apply_cli(
                server,
                &opened,
                (planned, input.confirm, vpn_servers::change_request),
            )
            .await
        }
    }
}
