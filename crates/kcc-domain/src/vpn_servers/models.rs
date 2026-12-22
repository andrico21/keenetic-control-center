//! The secret-free VPN server status the read returns.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::wireguard::WireGuardServer;
use crate::lenient;

/// Secret-free server configuration projection.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ServerConfigStatus {
    /// Whether the running configuration has this server: `Some(false)` when the router
    /// answered that the node was not found.
    #[serde(skip_deserializing)]
    pub configured: Option<bool>,
    /// Bound interface.
    pub interface: Option<Value>,
    /// Address-pool range.
    #[serde(rename = "pool-range")]
    pub pool_range: Option<Value>,
    /// DNS servers advertised to clients.
    #[serde(rename = "dns-servers")]
    pub dns_servers: Option<Value>,
    /// MTU.
    pub mtu: Option<Value>,
    /// MRU.
    pub mru: Option<Value>,
    /// Multiple-login policy.
    #[serde(rename = "multi-login")]
    pub multi_login: Option<Value>,
    /// Link control protocol settings (`lcp`), as the SSTP server reports them.
    pub lcp: Option<ServerLcp>,
    /// The server's settings block (`config`), as the SSTP server reports it.
    pub config: Option<ServerSettings>,
}

/// Link control protocol settings of a server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ServerLcp {
    /// LCP echo requests.
    pub echo: Option<LcpEcho>,
}

/// LCP echo requests of a server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LcpEcho {
    /// Unanswered echo requests before the link is dropped.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub count: Option<u64>,
    /// Seconds between echo requests.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub interval: Option<u64>,
}

/// The settings block of a server: only these non-secret fields are read.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ServerSettings {
    /// Whether client traffic is translated (NAT).
    #[serde(deserialize_with = "lenient::opt_boolean")]
    pub nat: Option<bool>,
    /// First address of the client pool.
    #[serde(rename = "pool-start", deserialize_with = "lenient::opt_text")]
    pub pool_start: Option<String>,
    /// Size of the client pool.
    #[serde(rename = "pool-size", deserialize_with = "lenient::opt_text")]
    pub pool_size: Option<String>,
    /// Bound interface.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub interface: Option<String>,
    /// Whether one account may sign in more than once at a time.
    #[serde(rename = "multi-login", deserialize_with = "lenient::opt_boolean")]
    pub multi_login: Option<bool>,
    /// Whether a new sign-in ends the account's earlier session.
    #[serde(rename = "session-preempt", deserialize_with = "lenient::opt_boolean")]
    pub session_preempt: Option<bool>,
    /// Whether the server disguises itself as an ordinary HTTPS site.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    pub camouflage: Option<bool>,
    /// Accounts with server access settings, in name order.
    pub users: Vec<ServerUser>,
}

/// One account's access to a server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ServerUser {
    /// Account name.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub name: Option<String>,
    /// Whether the account may use the server.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    pub access: Option<bool>,
    /// The address the account always gets.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub address: Option<String>,
}

/// Enabled service projection.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ServiceStatus {
    /// Service name.
    pub name: Option<String>,
    /// Enabled state.
    pub enabled: Option<bool>,
}

/// Secret-free VPN server state.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct VpnServerStatus {
    /// PPTP/L2TP server configuration.
    pub vpn: ServerConfigStatus,
    /// SSTP server configuration.
    pub sstp: ServerConfigStatus,
    /// OpenConnect server configuration.
    pub openconnect: ServerConfigStatus,
    /// WireGuard server interface bindings.
    pub wireguard_interfaces: Vec<Value>,
    /// The WireGuard servers: each bound interface the router also lists as a WireGuard
    /// connection, with its listen port and its client peers (public keys whole, no secret).
    pub wireguard_servers: Vec<WireGuardServer>,
    /// Whether the running configuration has the WireGuard server node: `Some(false)`
    /// when the router answered that it was not found.
    pub wireguard_configured: Option<bool>,
    /// IPsec/IKEv2 virtual-IP server configuration per crypto-map name.
    pub ipsec_virtual_ip: BTreeMap<String, Value>,
    /// Whether the running configuration has crypto maps: `Some(false)` when the router
    /// answered that the `crypto` node was not found.
    pub ipsec_configured: Option<bool>,
    /// Enabled VPN services.
    pub services: Vec<ServiceStatus>,
}
