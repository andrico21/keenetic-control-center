//! VPN status decoding: secret-free unless the read asks for WireGuard key values.

use alloc::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{
    VpnClientStatus, VpnClientType,
    tunnels::{self, ConfiguredTunnel, Keys, ShownTunnel},
};
use crate::{Result, RouterCtx, rc_nodes, read_show};

/// WireGuard status and settings in the 5.1.10 shape, by interface key.
type Tunnels = (
    BTreeMap<String, ShownTunnel>,
    BTreeMap<String, ConfiguredTunnel>,
);

/// Reads `show interface` and, when a WireGuard connection reports its status there in the
/// 5.1.10 shape (a `wireguard` member), the `interface` configuration node for its peers.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, two read requests; cancellation changes nothing on the router.
pub(super) async fn clients(router: &RouterCtx, keys: Keys) -> Result<Vec<VpnClientStatus>> {
    let value: Value = read_show(&router.client, &["show", "interface"]).await?;
    let root = value.pointer("/show/interface").unwrap_or(&value);
    let log_id = router.client.log_id();
    let shown = tunnels::shown(log_id, root)?;
    let node = if shown.is_empty() {
        None
    } else {
        rc_nodes::read(router, &[("interface", json!({}))])
            .await?
            .pop()
            .flatten()
    };
    let configured = match node {
        Some(tree) => tunnels::configured(log_id, &tree)?,
        None => BTreeMap::new(),
    };
    Ok(decode_clients(root, (shown, configured), keys))
}

/// Decodes supported VPN interfaces while dropping every unknown field.
fn decode_clients(root: &Value, mut tunnels: Tunnels, keys: Keys) -> Vec<VpnClientStatus> {
    root.as_object()
        .into_iter()
        .flat_map(serde_json::Map::iter)
        .filter_map(|(name, item)| decode_client(name, item, &mut tunnels, keys))
        .collect()
}

/// Selects the documented client type and its closed read model; a WireGuard connection
/// reported in the 5.1.10 shape takes its status and peers from `tunnels`.
fn decode_client(
    name: &str,
    value: &Value,
    tunnels: &mut Tunnels,
    keys: Keys,
) -> Option<VpnClientStatus> {
    let client_type = client_type(value.get("type")?.as_str()?)?;
    let wireguard = match tunnels.0.remove(name) {
        Some(shown) if client_type == VpnClientType::WireGuard => {
            Some(tunnels::status(shown, tunnels.1.remove(name), keys))
        }
        Some(_) | None => decode_for(client_type, VpnClientType::WireGuard, value),
    };
    Some(VpnClientStatus {
        id: value
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(name)
            .to_owned(),
        client_type,
        state: value
            .get("state")
            .and_then(Value::as_str)
            .map(str::to_owned),
        wireguard,
        openvpn: decode_for(client_type, VpnClientType::OpenVpn, value),
        ipsec: decode_for(client_type, VpnClientType::Ipsec, value),
        l2tp_ipsec: decode_for(client_type, VpnClientType::L2tpIpsec, value),
        pptp: decode_for(client_type, VpnClientType::Pptp, value),
        sstp: decode_for(client_type, VpnClientType::Sstp, value),
        zerotier: decode_for(client_type, VpnClientType::ZeroTier, value),
        openconnect: decode_for(client_type, VpnClientType::OpenConnect, value),
        proxy: decode_for(client_type, VpnClientType::Proxy, value),
    })
}

/// The VPN client type the router names `raw`, or `None` for any other interface type.
pub(super) fn client_type(raw: &str) -> Option<VpnClientType> {
    Some(match raw.to_ascii_lowercase().as_str() {
        "wireguard" => VpnClientType::WireGuard,
        "openvpn" => VpnClientType::OpenVpn,
        "ipsec" => VpnClientType::Ipsec,
        "l2tp" | "l2tp/ipsec" => VpnClientType::L2tpIpsec,
        "pptp" => VpnClientType::Pptp,
        "sstp" => VpnClientType::Sstp,
        "zerotier" => VpnClientType::ZeroTier,
        "openconnect" => VpnClientType::OpenConnect,
        "proxy" => VpnClientType::Proxy,
        _ => return None,
    })
}

/// Ignores unknown fields by deserializing only the selected typed projection.
fn decode_for<T>(actual: VpnClientType, expected: VpnClientType, value: &Value) -> Option<T>
where
    T: DeserializeOwned,
{
    (actual == expected)
        .then(|| serde_json::from_value(value.clone()).ok())
        .flatten()
}
