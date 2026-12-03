//! Removing one WireGuard peer: the peer the router lists by its public key, and the
//! read-backs of its removal.

use kcc_app::workflow::{CliChangeRequest, VerificationSpec};
use serde_json::{Value, json};

use super::read;
use crate::{ChangeOp, Result, RouterCtx, planning, pointer, rc_nodes, verification};

/// Refuses a removal of a peer that the router does not list exactly once on the
/// interface `name`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the interface or the peer is not listed,
/// [`crate::DomainError::ItemAmbiguous`] when the key is listed twice, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read; cancellation changes nothing on the router.
pub(super) async fn require_listed(router: &RouterCtx, name: &str, public_key: &str) -> Result<()> {
    let clients = read::clients(router).await?;
    let peers = clients
        .iter()
        .filter(|client| client.id == name)
        .filter_map(|client| client.wireguard.as_ref())
        .flat_map(|wireguard| &wireguard.peers)
        .filter(|peer| {
            peer.public_key
                .as_ref()
                .is_some_and(|key| key.expose() == public_key)
        });
    planning::only(peers).map(drop)
}

/// Whether the router keeps the peers of the interface `name` as configuration rows.
///
/// The 5.1.10 shape is the `wireguard.peer` rows of its `interface` node; an older router that
/// reports its peers only in `show interface` keeps none there.
///
/// # Errors
///
/// Returns the read's error ([`crate::DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
async fn keeps_rows(router: &RouterCtx, name: &str) -> Result<bool> {
    let node = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    Ok(node
        .and_then(|tree| {
            tree.get(name)
                .and_then(|interface| interface.pointer("/wireguard/peer"))
                .map(Value::is_array)
        })
        .unwrap_or(false))
}

/// The read-backs of a peer's removal.
///
/// Its `wireguard peer` line is gone from the running configuration and, where the router keeps
/// its peers as rows, no row of the interface's `peer` list holds its key. A row that is not an
/// object carrying a key fails the second, so an answer in another shape never reads as the
/// peer gone.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidResponse`] when the removal cannot be given its
/// configuration check, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn verification(
    router: &RouterCtx,
    operation: &ChangeOp,
    name: &str,
    public_key: &str,
) -> Result<Vec<VerificationSpec>> {
    let mut checks = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({}),
    ))?
    .verify;
    if keeps_rows(router, name).await? {
        let resource = ["show", "rc", "interface"].map(str::to_owned).to_vec();
        let field = format!("/{}/wireguard/peer", pointer::escape(name));
        checks.push(
            VerificationSpec::lacking(resource, field, json!({"key": public_key}))
                .keyed(vec!["key".to_owned()]),
        );
    }
    Ok(checks)
}
