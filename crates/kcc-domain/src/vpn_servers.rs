//! Secret-free VPN server configuration and service control.

pub mod models;
mod read;
mod render;
pub mod secrets;
mod verification;
pub mod wireguard;
mod wireguard_plan;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::Risk;
use serde_json::json;

use crate::{
    ChangeOp, DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx,
    cli_token, descriptor, planning::validate,
};

/// Service-backed VPN server kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VpnServerService {
    /// PPTP/L2TP server.
    Vpn,
    /// SSTP server.
    Sstp,
    /// IPsec/IKEv2 server.
    Ipsec,
    /// OpenConnect server.
    OpenConnect,
}

/// Secret-free server configuration projection.
pub type ServerConfigStatus = models::ServerConfigStatus;

/// Enabled service projection.
pub type ServiceStatus = models::ServiceStatus;

/// Secret-free VPN server state.
pub type VpnServerStatus = models::VpnServerStatus;

/// Non-secret VPN server mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    missing_docs,
    reason = "variant field names are the documented router arguments and repeating each name obscures the operation inventory"
)]
pub enum VpnServerChange {
    /// Enable or disable a VPN server service.
    Service {
        service: VpnServerService,
        enabled: bool,
    },
    /// Bind the PPTP/L2TP server to an interface.
    VpnInterface { interface: String },
    /// Set the PPTP/L2TP client address pool.
    VpnPool { begin: String, size: Option<u16> },
    /// Set PPTP/L2TP client DNS servers.
    VpnDns {
        primary: String,
        secondary: Option<String>,
    },
    /// Bind the SSTP server to an interface.
    SstpInterface { interface: String },
    /// Set the SSTP client address pool.
    SstpPool { begin: String, size: Option<u16> },
    /// Set SSTP client DNS servers.
    SstpDns {
        primary: String,
        secondary: Option<String>,
    },
    /// Bind an interface as a WireGuard server.
    WireGuardInterface { interface: String, enabled: bool },
    /// Bind the OpenConnect server to an interface.
    OpenConnectInterface { interface: String },
    /// Set the OpenConnect client address pool.
    OpenConnectPool { begin: String, size: Option<u16> },
    /// Add an OpenConnect client route.
    OpenConnectRoute { address: String, mask: String },
    /// Set OpenConnect client DNS servers.
    OpenConnectDns {
        primary: String,
        secondary: Option<String>,
    },
    /// Create an IPsec/IKEv2 crypto map.
    IpsecMap { name: String },
    /// Enable or disable virtual-IP service on a crypto map.
    IpsecVirtualIp { name: String, enabled: bool },
    /// Set a crypto-map virtual-IP pool.
    IpsecVirtualIpPool {
        name: String,
        begin: String,
        end: Option<String>,
        size: Option<u16>,
    },
    /// Set crypto-map virtual-IP DNS servers.
    IpsecVirtualIpDns {
        name: String,
        primary: String,
        secondary: Option<String>,
    },
}

/// VPN server reads.
const READS: &[OperationDescriptor] = &[descriptor::read("configuration", "vpn-server")];

/// VPN server writes.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("vpn_service", "service vpn-server"),
    descriptor::write("sstp_service", "service sstp-server"),
    descriptor::write("ipsec_service", "service ipsec"),
    descriptor::write("openconnect_service", "service oc-server"),
    descriptor::write("vpn_interface", "vpn-server interface"),
    descriptor::write("vpn_pool", "vpn-server pool-range"),
    descriptor::write("sstp_interface", "sstp-server interface"),
    descriptor::write("sstp_pool", "sstp-server pool-range"),
    descriptor::write("wireguard_interface", "wireguard-server interface"),
    descriptor::operation(
        "wireguard_listen_port",
        "interface wireguard listen-port",
        Risk::Management,
        Permission::Write,
    ),
    descriptor::write(
        "wireguard_peer_routing",
        "interface wireguard peer allow-ips",
    ),
    descriptor::write("openconnect_interface", "oc-server interface"),
    descriptor::write("openconnect_pool", "oc-server pool-range"),
    descriptor::write("ipsec_virtual_ip", "crypto map virtual-ip enable"),
    descriptor::write("ike_psk", "crypto ike key"),
    descriptor::operation(
        "password",
        "user password plain",
        Risk::Management,
        Permission::ManageUsers,
    ),
];

/// VPN server domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::VpnServers,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

/// Reads only explicitly selected non-secret VPN server configuration fields.
///
/// Each server node is asked whole in its own item of one batch: a node the running
/// configuration lacks reads as not configured (`configured: Some(false)`). Every node is
/// masked ([`kcc_config::mask::mask_json`]) before only the listed fields are decoded.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_servers(router: &RouterCtx) -> Result<VpnServerStatus> {
    read::servers(router).await
}

/// Plans one non-secret catalog-validated VPN server mutation.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_change(router: &RouterCtx, change: &VpnServerChange) -> Result<ChangeOp> {
    if let VpnServerChange::IpsecMap { name }
    | VpnServerChange::IpsecVirtualIp { name, enabled: _ }
    | VpnServerChange::IpsecVirtualIpPool {
        name,
        begin: _,
        end: _,
        size: _,
    }
    | VpnServerChange::IpsecVirtualIpDns {
        name,
        primary: _,
        secondary: _,
    } = change
    {
        cli_token::validate(name)?;
    }
    let (path, body, line) = render::input(change)?;
    let verify = verification::specs(change, path, &body);
    let validated = validate(router, path, &body)?;
    let mut operation = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    operation.push(ValidatedCli::new(line, validated)?);
    Ok(operation)
}

/// Plans one change of a WireGuard server: the listen port or a client peer's routing mode.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such server or peer,
/// [`DomainError::Validation`] for a port of 0, a value the server already has and a refusal of
/// the catalog, and the errors of the router reads.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
#[inline]
pub async fn plan_wireguard(
    router: &RouterCtx,
    change: &wireguard::WireGuardServerChange,
) -> Result<ChangeOp> {
    wireguard_plan::plan(router, change).await
}

/// Whether the router binds the WireGuard interface `interface` as a VPN server, in any letter
/// case.
///
/// A bound server's listen port is where remote clients reach the router, so every path that
/// writes it is a management change.
///
/// # Errors
///
/// Returns the errors of the router read; a read that fails does not say the interface is not
/// bound.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub(crate) async fn wireguard_bound(router: &RouterCtx, interface: &str) -> Result<bool> {
    read::wireguard_bound(router, interface).await
}

/// Converts a VPN server plan to protected workflow input.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    if operation.commands.is_empty() {
        return Err(DomainError::InvalidResponse);
    }
    Ok(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"domain":"vpn_servers"}),
    ))
}
