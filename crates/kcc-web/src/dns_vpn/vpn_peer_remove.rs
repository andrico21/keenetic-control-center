//! Removing a WireGuard peer by its whole public key, after a plain confirmation.
//!
//! The peers table opens the confirmation, which shows the peer's whole public key; the removal
//! then goes through the change workflow and the peers are read back. The query names the
//! connection and the key. A write reads the peers again, takes the key from the router's own
//! answer and answers 404 for a key the connection does not list, so nothing is sent for it and
//! no other peer is ever removed.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::vpn_clients::{self, VpnClientChange};
use kcc_i18n::{bundle::tr, keys};

use super::{
    screen::read_back,
    vpn_pages::{Spot, region},
    vpn_peer_edit::listed,
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, missing, shown_query, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission, rejected::Rejected},
    },
    routing_page::reply::{ConfirmDialog, Replying, unread},
};

/// The removal, audited as `web.vpn_peer_remove`: the operation that adds peers.
const REMOVE: Operation = Operation::write(
    &vpn_clients::DESCRIPTOR,
    "wireguard_peer",
    "web.vpn_peer_remove",
);

/// The connection and the whole public key a removal's query names.
///
/// # Errors
///
/// Answers 404 when the query names no connection or no key.
fn target(query: Vec<(String, String)>) -> Result<(String, String), Answer> {
    let values = Params::of(query);
    let tunnel = values.text("tunnel").trim().to_owned();
    let key = values.text("peer").to_owned();
    if tunnel.is_empty() || key.is_empty() {
        return Err(missing());
    }
    Ok((tunnel, key))
}

/// The address of the removal of the peer `key` of `tunnel` on `router`.
fn address(router: &str, tunnel: &str, key: &str) -> String {
    with_query(
        &format!("/ui/r/{router}/vpn/peer/remove"),
        &[("tunnel", tunnel), ("peer", key)],
    )
}

/// `GET /ui/r/{router}/vpn/peer/remove?tunnel=&peer=`: asks first, showing the whole key.
///
/// # Errors
///
/// Answers 404 for a malformed request, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let (tunnel, key) = target(query)?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set("key", key.clone());
    let title = tr(locale, keys::WEB_VPN_PEER_REMOVE_TITLE, Some(&args));
    let url = address(&router, &tunnel, &key);
    Ok(ConfirmDialog::new(locale, title, keys::WEB_VPN_PEER_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/vpn/peer/remove?tunnel=&peer=`: removes the peer and reads the
/// peers back.
///
/// # Errors
///
/// Answers 404 for a key the connection does not list, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let (tunnel, key) = target(query)?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let resubmit = Resubmit::new(address(&router, &tunnel, &key), "#page-outcome");
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, ctx| {
                    let found = listed(ctx, &tunnel, &key)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    found.map(|peer| peer.key).ok_or(Rejected::Missing)
                },
                async |public_key, ctx| {
                    let operation = vpn_clients::plan_change(
                        ctx,
                        &VpnClientChange::RemoveWireGuardPeer {
                            name: tunnel.clone(),
                            public_key,
                        },
                    )
                    .await?;
                    let request = vpn_clients::change_request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| {
                    let spot = Spot::Peers(tunnel.clone());
                    let viewer = spot
                        .viewer(ctx, &user, &router)
                        .with_table_query(shown_query(&headers));
                    read_back(region(ctx, &spot, &viewer).await)
                },
            )
            .await,
    )
}
