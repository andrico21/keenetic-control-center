//! Removing one WireGuard peer: the peer the router lists by its public key, and the
//! read-backs of its removal.

use kcc_app::workflow::{CliChangeRequest, VerificationSpec};
use serde_json::{Value, json};

use super::{peer_readback, read, tunnels::Keys};
use crate::{ChangeOp, DomainError, Result, RouterCtx, planning, rc_nodes, verification};

/// What the router's `interface` configuration node holds for the peers of one interface.
struct Rows {
    /// Whether the node has a `wireguard.peer` member for the interface, of whatever shape.
    kept: bool,
    /// How many of its rows name the peer's key.
    named: usize,
}

/// Reads the `wireguard.peer` rows of the interface `name` that name `public_key`.
///
/// The 5.1.10 shape is the `wireguard.peer` rows of its `interface` node; an older router that
/// reports its peers only in `show interface` keeps none there.
///
/// # Errors
///
/// Returns the read's error ([`DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
async fn rows(router: &RouterCtx, name: &str, public_key: &str) -> Result<Rows> {
    let node = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    let peers = node.as_ref().and_then(|tree| {
        let interface = tree.get(name)?;
        interface.pointer("/wireguard/peer")
    });
    let count = |listed: &Value| match listed {
        Value::Array(items) => items.iter().filter(|row| keyed(row, public_key)).count(),
        Value::Object(_) => usize::from(keyed(listed, public_key)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
    };
    Ok(Rows {
        kept: peers.is_some(),
        named: peers.map_or(0, count),
    })
}

/// Whether `row` is an object whose `key` is `public_key`.
fn keyed(row: &Value, public_key: &str) -> bool {
    row.get("key").and_then(Value::as_str) == Some(public_key)
}

/// The read-backs of the removal of the peer `public_key` of the interface `name`, after the
/// router is known to list that peer exactly once.
///
/// Its `wireguard peer` line is gone from the running configuration and, where the router keeps
/// its peers as rows, no row of the interface's `peer` list holds its key. A row that is not an
/// object carrying a key fails the second, so an answer in another shape never reads as the
/// peer gone.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the interface or the peer is not listed,
/// [`DomainError::ItemAmbiguous`] when the key is listed twice, [`DomainError::InvalidResponse`]
/// when the removal cannot be given its configuration check, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read-only requests; cancellation changes nothing on the router.
pub(super) async fn verification(
    router: &RouterCtx,
    operation: &ChangeOp,
    name: &str,
    public_key: &str,
) -> Result<Vec<VerificationSpec>> {
    let clients = read::clients(router, Keys::Hidden).await?;
    let listed = clients
        .iter()
        .filter(|client| client.id == name)
        .filter_map(|client| client.wireguard.as_ref())
        .flat_map(|wireguard| wireguard.peers.keys())
        .filter(|key| key.as_str() == public_key);
    planning::only(listed).map(drop)?;
    let held = rows(router, name, public_key).await?;
    if held.named > 1 {
        return Err(DomainError::ItemAmbiguous);
    }
    let mut checks = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({}),
    ))?
    .verify;
    if held.kept {
        checks.push(
            VerificationSpec::lacking(
                peer_readback::resource(),
                peer_readback::rows(name),
                json!({"key": public_key}),
            )
            .keyed(vec!["key".to_owned()]),
        );
    }
    Ok(checks)
}

/// Refuses the removal of an allowed-address pair the peer `public_key` of the interface
/// `name` does not hold, spelled as the router lists it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the interface, the peer or the pair is not listed,
/// and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read-only requests; cancellation changes nothing on the router.
pub(super) async fn require_address(
    router: &RouterCtx,
    (name, public_key): (&str, &str),
    (address, mask): (&str, &str),
) -> Result<()> {
    let held = read::clients(router, Keys::Hidden)
        .await?
        .iter()
        .filter(|client| client.id == name)
        .filter_map(|client| client.wireguard.as_ref())
        .filter_map(|wireguard| wireguard.peers.get(public_key))
        .filter_map(|peer| peer.allowed_ips.as_deref())
        .any(|parts| {
            parts
                .as_chunks::<2>()
                .0
                .iter()
                .any(|[at, width]| at == address && width == mask)
        });
    if held {
        Ok(())
    } else {
        Err(DomainError::ItemAbsent)
    }
}
