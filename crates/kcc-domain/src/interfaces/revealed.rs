//! The interface reads with the WireGuard keys shown.
//!
//! The router's `show interface` answer holds a connection's peers by public key and no key
//! values; the keys come from the VPN clients read that asked for them. They are written next
//! to the members the interface read already shows, and no other secret-named member changes.

use kcc_rci::ObjectName;
use secrecy::ExposeSecret as _;
use serde::Serialize;
use serde_json::Value;

use super::{Interface, read_interface, read_interfaces};
use crate::{
    DomainError, Result, RouterCtx,
    vpn_clients::{self, KeyState, WireGuardStatus},
};

/// `value` as JSON.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when `value` does not serialize.
fn document<T>(value: &T) -> Result<Value>
where
    T: Serialize,
{
    serde_json::to_value(value).map_err(|_error| DomainError::InvalidResponse)
}

/// `key`'s value as a JSON string, when it has one.
fn text(key: Option<&KeyState>) -> Option<Value> {
    key.and_then(KeyState::value)
        .map(|secret| Value::String(secret.expose_secret().to_owned()))
}

/// Writes the keys `wireguard` holds into `interface`, the JSON of one interface read: the
/// connection's `private-key` and the `preshared-key` of each `peer` row whose public key it
/// lists.
fn show_keys(interface: &mut Value, wireguard: &WireGuardStatus) {
    let Some(Value::Object(tunnel)) = interface.get_mut("wireguard") else {
        return;
    };
    if let Some(key) = text(wireguard.private_key.as_ref()) {
        drop(tunnel.insert("private-key".to_owned(), key));
    }
    let Some(Value::Array(rows)) = tunnel.get_mut("peer") else {
        return;
    };
    for row in rows {
        let preshared = row
            .get("public-key")
            .and_then(Value::as_str)
            .and_then(|public| wireguard.peers.get(public))
            .and_then(|peer| text(peer.preshared_key.as_ref()));
        if let (Some(key), Value::Object(members)) = (preshared, row) {
            drop(members.insert("preshared-key".to_owned(), key));
        }
    }
}

/// The interface list as JSON with the keys of every WireGuard connection shown.
///
/// # Errors
///
/// Returns the error of either read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
pub(super) async fn interfaces(router: &RouterCtx) -> Result<Value> {
    let mut list = document(&read_interfaces(router).await?)?;
    for client in vpn_clients::read_clients_revealed(router).await? {
        if let (Some(interface), Some(wireguard)) = (list.get_mut(&client.id), &client.wireguard) {
            show_keys(interface, wireguard);
        }
    }
    Ok(list)
}

/// The interface `name` as JSON with its WireGuard keys shown.
///
/// # Errors
///
/// Returns the error of either read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
pub(super) async fn interface(router: &RouterCtx, name: &ObjectName) -> Result<Value> {
    let read: Interface = read_interface(router, name).await?;
    let mut one = document(&read)?;
    let clients = vpn_clients::read_clients_revealed(router).await?;
    if let Some(wireguard) = clients
        .iter()
        .find(|client| client.id == name.as_str())
        .and_then(|client| client.wireguard.as_ref())
    {
        show_keys(&mut one, wireguard);
    }
    Ok(one)
}
