//! VPN client status, non-secret configuration, and WireGuard import.

pub(crate) mod change;
mod import;
mod import_fields;
pub(crate) mod peer_readback;
mod peer_removal;
mod read;
mod render;
pub mod secrets;
pub mod tunnel;
mod tunnels;
pub mod wireguard;
#[path = "vpn_clients/wireguard/fields.rs"]
mod wireguard_fields;
#[path = "vpn_clients/wireguard/parser.rs"]
mod wireguard_parser;
pub mod wireguard_status;

use core::result::Result as CoreResult;

use kcc_app::workflow::CliChangeRequest;
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use serde_json::Value;

use self::wireguard::{WireGuardConfig, WireGuardParseError};
use crate::{ChangeOp, DomainDescriptor, DomainId, Result, RouterCtx, descriptor};

/// Supported VPN client interface type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[non_exhaustive]
pub enum VpnClientType {
    /// WireGuard tunnel.
    WireGuard,
    /// OpenVPN tunnel.
    OpenVpn,
    /// IPsec site-to-site tunnel.
    Ipsec,
    /// L2TP/IPsec tunnel.
    L2tpIpsec,
    /// PPTP tunnel.
    Pptp,
    /// SSTP tunnel.
    Sstp,
    /// ZeroTier network.
    ZeroTier,
    /// OpenConnect tunnel.
    OpenConnect,
    /// HTTP or SOCKS proxy tunnel.
    Proxy,
}

/// What a read reports of a WireGuard private or preshared key.
pub type KeyState = wireguard_status::KeyState;

/// WireGuard peer status.
pub type WireGuardPeerStatus = wireguard_status::WireGuardPeerStatus;

/// WireGuard client details.
pub type WireGuardStatus = wireguard_status::WireGuardStatus;

/// Secret-presence marker used by read models.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct SecretPresence {
    /// Whether the router reports a configured secret.
    pub present: bool,
}

/// Non-secret OpenVPN client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct OpenVpnStatus {
    /// Whether routes supplied by the server are accepted.
    #[serde(rename = "accept-routes")]
    pub accept_routes: Option<bool>,
    /// Whether name servers supplied by the server are accepted.
    #[serde(rename = "name-servers")]
    pub name_servers: Option<bool>,
}

/// Non-secret IPsec client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct IpsecStatus {
    /// Negotiated or configured profile name.
    pub profile: Option<String>,
    /// Remote peer address.
    pub peer: Option<String>,
    /// Whether a preshared key exists, never its value.
    #[serde(rename = "preshared-key")]
    pub preshared_key_present: Option<SecretPresence>,
}

/// Whether the router reports a value at all, read without keeping it.
///
/// # Errors
///
/// Returns the deserializer's error when the input is not well formed.
fn reported<'de, D>(deserializer: D) -> CoreResult<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<IgnoredAny>::deserialize(deserializer).map(|value| value.map(|_| true))
}

/// Non-secret PPP-derived VPN client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PppVpnStatus {
    /// Whether the router reports a server, never its name: the server is a secret.
    #[serde(rename = "peer", deserialize_with = "reported")]
    pub peer_set: Option<bool>,
    /// Authentication secret presence, never its value.
    #[serde(rename = "password")]
    pub password_present: Option<SecretPresence>,
}

/// Non-secret ZeroTier client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ZeroTierStatus {
    /// Joined network id.
    #[serde(rename = "network-id")]
    pub network_id: Option<String>,
    /// Whether managed addresses are accepted.
    #[serde(rename = "accept-addresses")]
    pub accept_addresses: Option<bool>,
    /// Whether managed routes are accepted.
    #[serde(rename = "accept-routes")]
    pub accept_routes: Option<bool>,
}

/// Non-secret OpenConnect client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct OpenConnectStatus {
    /// Selected protocol.
    pub protocol: Option<String>,
    /// Authentication group.
    pub authgroup: Option<String>,
    /// Whether routes are accepted.
    #[serde(rename = "accept-routes")]
    pub accept_routes: Option<bool>,
    /// Whether addresses are accepted.
    #[serde(rename = "accept-addresses")]
    pub accept_addresses: Option<bool>,
}

/// Non-secret proxy client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ProxyStatus {
    /// Proxy protocol.
    pub protocol: Option<String>,
    /// Upstream host.
    pub upstream: Option<Value>,
}

/// Per-interface VPN client status from `show interface`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct VpnClientStatus {
    /// Interface id.
    pub id: String,
    /// Interface type.
    pub client_type: VpnClientType,
    /// Operational state.
    pub state: Option<String>,
    /// WireGuard details when applicable.
    pub wireguard: Option<WireGuardStatus>,
    /// OpenVPN details when applicable.
    pub openvpn: Option<OpenVpnStatus>,
    /// IPsec details when applicable.
    pub ipsec: Option<IpsecStatus>,
    /// L2TP/IPsec details when applicable.
    pub l2tp_ipsec: Option<PppVpnStatus>,
    /// PPTP details when applicable.
    pub pptp: Option<PppVpnStatus>,
    /// SSTP details when applicable.
    pub sstp: Option<PppVpnStatus>,
    /// ZeroTier details when applicable.
    pub zerotier: Option<ZeroTierStatus>,
    /// OpenConnect details when applicable.
    pub openconnect: Option<OpenConnectStatus>,
    /// Proxy details when applicable.
    pub proxy: Option<ProxyStatus>,
}

/// WireGuard ASC parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct WireGuardAsc {
    /// Ordered ASC parameter values.
    pub values: Vec<String>,
}

impl WireGuardAsc {
    /// Creates ASC parameters from values in router order (`jc`, `jmin`, `jmax`, `s1`, `s2`,
    /// `h1`..`h4`, `s3`, `s4`, `i1`..`i5`); more than sixteen values are refused.
    #[inline]
    #[must_use]
    pub const fn new(values: Vec<String>) -> Self {
        Self { values }
    }
}

/// One non-secret VPN client mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    missing_docs,
    reason = "variant field names are the documented router arguments and repeating each name obscures the operation inventory"
)]
pub enum VpnClientChange {
    /// Create an interface.
    Create { name: String },
    /// Delete an interface.
    Delete { name: String },
    /// Enable or disable an interface.
    Enabled { name: String, enabled: bool },
    /// Ask the router to generate a WireGuard private key.
    GenerateWireGuardPrivateKey { name: String },
    /// Set a WireGuard listen port.
    WireGuardListenPort { name: String, port: u16 },
    /// Create a WireGuard peer by public key.
    WireGuardPeer { name: String, public_key: String },
    /// Remove the WireGuard peer of the interface `name` with `public_key`, with its
    /// endpoint, allowed addresses and keys; refused unless the router lists exactly one
    /// such peer.
    RemoveWireGuardPeer { name: String, public_key: String },
    /// Set a WireGuard peer endpoint.
    WireGuardEndpoint {
        name: String,
        public_key: String,
        address: String,
        port: u16,
    },
    /// Add one WireGuard peer allowed-address pair.
    WireGuardAllowedIp {
        name: String,
        public_key: String,
        address: String,
        mask: String,
    },
    /// Remove one WireGuard peer allowed-address pair.
    WireGuardAllowedIpRemove {
        name: String,
        public_key: String,
        address: String,
        mask: String,
    },
    /// Set a WireGuard peer keepalive interval.
    WireGuardKeepalive {
        name: String,
        public_key: String,
        seconds: u16,
    },
    /// Set WireGuard ASC parameters.
    WireGuardAsc { name: String, asc: WireGuardAsc },
    /// Set a ZeroTier network id.
    ZeroTierNetwork { name: String, network_id: String },
    /// Toggle ZeroTier managed addresses.
    ZeroTierAcceptAddresses { name: String, enabled: bool },
    /// Toggle ZeroTier managed routes.
    ZeroTierAcceptRoutes { name: String, enabled: bool },
    /// Toggle OpenVPN routes supplied by the server.
    OpenVpnAcceptRoutes { name: String, enabled: bool },
    /// Toggle OpenVPN name servers supplied by the server.
    OpenVpnNameServers { name: String, enabled: bool },
    /// Set an OpenConnect protocol.
    OpenConnectProtocol { name: String, protocol: String },
    /// Toggle OpenConnect managed addresses.
    OpenConnectAcceptAddresses { name: String, enabled: bool },
    /// Toggle OpenConnect managed routes.
    OpenConnectAcceptRoutes { name: String, enabled: bool },
    /// Set a proxy protocol.
    ProxyProtocol { name: String, protocol: String },
    /// Set a proxy upstream.
    ProxyUpstream {
        name: String,
        host: String,
        port: Option<u16>,
    },
    /// Create a non-secret IKE policy.
    IkePolicy { name: String },
    /// Create a non-secret IKE proposal.
    IkeProposal { name: String },
    /// Create a non-secret IPsec profile.
    IpsecProfile { name: String },
    /// Create a non-secret IPsec transform set.
    IpsecTransformSet { name: String },
    /// Create a non-secret crypto map.
    CryptoMap { name: String },
}

/// VPN client domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::VpnClients,
    read_ops: &[
        descriptor::read("interfaces", "show interface"),
        descriptor::read("tunnels", "show interface"),
    ],
    write_ops: change::WRITES,
    required_components: &[],
};

/// Reads and classifies all supported VPN client interfaces without secret values: a private
/// or preshared key shows only whether the router has one.
///
/// A WireGuard connection that reports its status under `wireguard` (5.1.10) lists every
/// peer of that status and of the `interface` configuration node, joined by public key.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`],
/// [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read_clients(router: &RouterCtx) -> Result<Vec<VpnClientStatus>> {
    read::clients(router, tunnels::Keys::Hidden).await
}

/// [`read_clients`] that keeps the WireGuard key values the router reports.
///
/// Each private key and each peer's preshared key is kept, as text, in its [`KeyState`], which
/// serializes as the key in place of its presence marker. Call it only for a caller allowed to
/// see key values. A peer the router lists twice, and a key it does not report or reports as
/// anything but text, keep no value.
///
/// # Errors
///
/// As [`read_clients`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read_clients_revealed(router: &RouterCtx) -> Result<Vec<VpnClientStatus>> {
    read::clients(router, tunnels::Keys::Shown).await
}

/// Parses a standard WireGuard configuration before any router request.
///
/// # Errors
///
/// Returns the first parse failure met, reading line by line: [`WireGuardParseError::Malformed`]
/// for a line that is not `key = value`, that precedes every section, or for an empty, over-long
/// or control-character `ObfsKey`; [`WireGuardParseError::UnknownSection`] and
/// [`WireGuardParseError::UnknownField`] for a name the format does not have;
/// [`WireGuardParseError::Duplicate`] for a repeated `[Interface]` section or field;
/// [`WireGuardParseError::InvalidKey`] for a key that is not Base64 of 32 bytes;
/// [`WireGuardParseError::InvalidInteger`] for a port or keepalive that is not a 16-bit number;
/// and [`WireGuardParseError::Missing`] when `[Interface]`, `[Peer]` or a peer's `PublicKey` is
/// absent.
#[inline]
pub fn parse_wireguard_config(text: &str) -> CoreResult<WireGuardConfig, WireGuardParseError> {
    wireguard_parser::parse(text)
}

/// Plans a non-secret catalog-validated VPN client mutation.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`crate::DomainError::Validation`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, management classification performs read-only topology requests.
#[inline]
pub async fn plan_change(router: &RouterCtx, change: &VpnClientChange) -> Result<ChangeOp> {
    change::plan(router, change).await
}

/// Plans imported private and peer keys through protected requests, generating a key when absent.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`crate::DomainError::Validation`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, management classification performs read-only topology requests.
#[inline]
pub async fn plan_wireguard_import(
    router: &RouterCtx,
    name: &str,
    config: &WireGuardConfig,
) -> Result<ChangeOp> {
    import::plan(router, name, config).await
}

/// Converts a VPN client plan to protected workflow input.
///
/// # Errors
///
/// Returns `DomainError::InvalidResponse` when the plan holds no command, or when a plan without
/// read-back checks has a command that cannot be given one (a secret-bearing command, or a line
/// that is not exactly one configuration row).
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    change::request(operation)
}

/// Plans one WireGuard peer's preshared key through a protected request; the read-back
/// checks only that the router reports a key, never its value.
///
/// # Errors
///
/// Returns `DomainError::InvalidCliToken` when the interface name or the peer public key is not
/// one safe CLI word, `DomainError::Validation` when the catalog refuses the key, and
/// `DomainError::InvalidResponse` when the secret command cannot be bound to its template.
#[inline]
pub fn plan_wireguard_peer_psk(
    router: &RouterCtx,
    name: &str,
    public_key: &str,
    key: secrecy::SecretString,
) -> Result<ChangeOp> {
    import::peer_preshared(router, name, public_key, key)
}
