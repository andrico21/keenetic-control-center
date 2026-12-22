//! Reading the VPN server nodes of the running configuration.
//!
//! Each node is asked whole (`crypto` along its one `map` path) as its own item of one
//! batch, so a node the router lacks reads as not configured. Every returned node may hold
//! secret-named members (the SSTP `config.users` map can), so it is masked before anything
//! is decoded, and only the listed fields are decoded.

use alloc::collections::BTreeMap;

use kcc_config::mask::mask_json;
use serde_json::{Value, json};

use super::{
    models::{ServerConfigStatus, ServiceStatus, VpnServerStatus},
    wireguard,
};
use crate::{RouterCtx, decode, lenient, rc_nodes, vpn_clients};

/// What a masked secret-named member reads.
const MASK: &str = "<redacted>";

/// Reads and decodes the VPN server nodes.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the request fails, and
/// [`crate::DomainError::UnreadableAnswer`] when a server node is not an object or a
/// decoded field has another kind.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn servers(router: &RouterCtx) -> crate::Result<VpnServerStatus> {
    let requested = [
        ("vpn-server", json!({})),
        ("sstp-server", json!({})),
        ("oc-server", json!({})),
        ("wireguard-server", json!({})),
        ("crypto", json!({"map": {}})),
        ("service", json!({})),
    ];
    let mut nodes = rc_nodes::read(router, &requested)
        .await?
        .into_iter()
        .map(|node| node.map(masked));
    let mut next = || nodes.next().flatten();
    let log_id = router.client.log_id();
    let vpn = server(log_id, "vpn-server", next())?;
    let sstp = server(log_id, "sstp-server", next())?;
    let openconnect = server(log_id, "oc-server", next())?;
    let wireguard = next();
    let crypto = next();
    let service = next();
    let wireguard_interfaces = wireguard
        .as_ref()
        .and_then(|node| node.get("interface"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let wireguard_servers = if wireguard_interfaces.is_empty() {
        Vec::new()
    } else {
        wireguard::servers(
            &wireguard_interfaces,
            &vpn_clients::read_clients(router).await?,
        )
    };
    Ok(VpnServerStatus {
        vpn,
        sstp,
        openconnect,
        wireguard_configured: Some(wireguard.is_some()),
        wireguard_interfaces,
        wireguard_servers,
        ipsec_configured: Some(crypto.is_some()),
        ipsec_virtual_ip: virtual_ips(crypto.as_ref()),
        services: services(service.as_ref()),
    })
}

/// Whether the router binds the WireGuard interface `interface` as a server, in any letter case.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the request fails.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn wireguard_bound(router: &RouterCtx, interface: &str) -> crate::Result<bool> {
    let node = rc_nodes::read(router, &[("wireguard-server", json!({}))])
        .await?
        .pop()
        .flatten();
    Ok(node
        .as_ref()
        .and_then(|bound| bound.get("interface"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(wireguard::bound_name)
        .any(|name| name.eq_ignore_ascii_case(interface)))
}

/// The node with its secret-named members masked.
///
/// `config.users` is keyed by user name, and a name such as `token` or `secretary` looks
/// secret to the masker, which would replace the whole entry and lose the account. So the
/// entries that are objects become rows first (a re-shaping that decodes nothing, the key
/// moving into `name`), and the masker then reaches only the members inside each row.
fn masked(mut node: Value) -> Value {
    if let Some(users) = node.pointer_mut("/config/users") {
        if let Value::Object(entries) = users {
            entries.retain(|_, entry| entry.is_object());
        }
        *users = lenient::keyed_rows(users, "name");
    }
    mask_json(&mut node, MASK);
    node
}

/// The server node `node` decoded, `configured` set; a node the router lacks is the
/// default with `configured: Some(false)`.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when the node does not decode.
fn server(log_id: &str, name: &str, node: Option<Value>) -> crate::Result<ServerConfigStatus> {
    let Some(found) = node else {
        return Ok(ServerConfigStatus {
            configured: Some(false),
            ..ServerConfigStatus::default()
        });
    };
    let mut status: ServerConfigStatus = decode::value(log_id, &format!("show rc {name}"), &found)?;
    status.configured = Some(true);
    Ok(status)
}

/// The `virtual-ip` settings of each crypto map in the `crypto` node.
fn virtual_ips(crypto: Option<&Value>) -> BTreeMap<String, Value> {
    crypto
        .and_then(|node| node.get("map"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, map)| Some((name.clone(), map.get("virtual-ip")?.clone())))
        .collect()
}

/// The services of the `service` node: a list of `{name, enabled}` rows, or the object of
/// service names and their state that 5.1.10 answers; a row of another shape is skipped.
fn services(service: Option<&Value>) -> Vec<ServiceStatus> {
    let rows = match service {
        Some(object @ Value::Object(_)) => lenient::keyed_scalars(object, "name", "enabled"),
        Some(other) => other.clone(),
        None => Value::Null,
    };
    rows.as_array().map_or_default(|listed| {
        listed
            .iter()
            .filter_map(|row| serde_json::from_value(row.clone()).ok())
            .collect()
    })
}
