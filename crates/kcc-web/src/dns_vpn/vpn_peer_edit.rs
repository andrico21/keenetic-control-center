//! The peer an edit dialog names.
//!
//! A peer is addressed by its whole public key, as the router does. A write never trusts the
//! key alone: it reads the peers again, finds the peer of that exact key in the connection
//! and plans its changes from the router's own answer, so a key the router does not list
//! names no peer and nothing is sent.

use kcc_domain::{
    Result as DomainResult, RouterCtx,
    vpn_clients::{self, WireGuardPeerStatus},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{vpn_actions::reading, vpn_forms::VpnForm};
use crate::page_kit::{action::Action, request::Params, respond::Answer};

/// The finding of a key that names no peer of the connection; a dialog shows it as its
/// problem.
pub(crate) const CHANGED: (&str, MessageKey) = ("peer_row", keys::WEB_VPN_ERROR_PEER_CHANGED);

/// A peer of a connection, as the router lists it now.
pub(crate) struct Edited {
    /// The peer's whole public key, as the router lists it.
    pub key: String,
    /// What the router reports of the peer.
    pub peer: WireGuardPeerStatus,
}

/// `action` again, and the peer the form edits as the router lists it now; `None` for a form
/// that edits none, and for a key the connection does not list.
///
/// # Errors
///
/// Answers the audited failure when the connections cannot be read.
// NOT cancel-safe: an abandoned append may still be written.
pub(super) async fn edited<'call>(
    action: Action<'call>,
    form: VpnForm,
    values: &Params,
) -> Result<(Action<'call>, Option<Edited>), Answer> {
    if form != VpnForm::PeerEdit {
        return Ok((action, None));
    }
    let (tunnel, key) = (values.text("tunnel").trim(), values.text("peer"));
    reading(action, async |ctx| listed(ctx, tunnel, key).await).await
}

/// The peer of the connection `tunnel` whose public key is exactly `key`, from the peers
/// the router reports now.
///
/// # Errors
///
/// Returns the domain's error when the connections cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn listed(
    ctx: &RouterCtx,
    tunnel: &str,
    key: &str,
) -> DomainResult<Option<Edited>> {
    let clients = vpn_clients::read_clients(ctx).await?;
    Ok(clients
        .into_iter()
        .find(|client| client.id == tunnel)
        .and_then(|client| client.wireguard)
        .and_then(|mut wireguard| wireguard.peers.remove_entry(key))
        .map(|(listed, peer)| Edited { key: listed, peer }))
}
