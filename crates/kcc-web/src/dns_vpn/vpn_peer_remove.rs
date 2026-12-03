//! Removing a WireGuard peer: the peers table opens a confirmation that asks for the peer's
//! key fingerprint typed back, then removes that one peer through the change workflow and
//! reads the peers back.
//!
//! The query names the connection and the peer's row token; a write reads the peers again,
//! takes the key from the router's own answer and answers 404 for a token that names no
//! peer, so nothing is sent for it.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    RouterCtx,
    vpn_clients::{self, VpnClientChange},
};
use kcc_i18n::{keys, locale::Locale};

use super::{
    screen::read_back,
    vpn_pages::{Spot, region},
    vpn_peer_token::{PeerToken, named},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::TypedNameForm,
        failure::plan_failure,
        family::Family,
        removal::Removal,
        request::{Params, missing, shown_query, with_query},
        respond::Answer,
        submit::{Planned, rejected::Rejected},
    },
};

/// The removal, audited as `web.vpn_peer_remove`: the operation that adds peers.
const REMOVE: Operation = Operation::write(
    &vpn_clients::DESCRIPTOR,
    "wireguard_peer",
    "web.vpn_peer_remove",
);

/// The connection and the peer token a removal's query names.
///
/// # Errors
///
/// Answers 404 when the query names no connection or no peer token.
fn target(query: Vec<(String, String)>) -> Result<(String, PeerToken), Answer> {
    let values = Params::of(query);
    let token = PeerToken::parse(values.text("peer")).ok_or_else(missing)?;
    let tunnel = values.text("tunnel").trim().to_owned();
    if tunnel.is_empty() {
        return Err(missing());
    }
    Ok((tunnel, token))
}

/// The removal of the peer `token` of `tunnel` on `router`.
fn removal<'token>(router: &str, tunnel: &str, token: &'token PeerToken) -> Removal<'token> {
    Removal::new(
        REMOVE,
        with_query(
            &format!("/ui/r/{router}/vpn/peer/remove"),
            &[("tunnel", tunnel), ("peer", token.to_string().as_str())],
        ),
        token.fingerprint(),
        (
            keys::WEB_VPN_PEER_REMOVE_TITLE,
            keys::WEB_VPN_PEER_REMOVE_TEXT,
        ),
    )
}

/// `GET /ui/r/{router}/vpn/peer/remove?tunnel=&peer=`: asks for the peer's fingerprint.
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
    let (tunnel, token) = target(query)?;
    removal(&router, &tunnel, &token)
        .ask(&state, &user, &router)
        .await
}

/// The key of the peer `token` names on `tunnel`, read from the router now.
///
/// # Errors
///
/// Returns the failure to show when the connections cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn key(
    ctx: &RouterCtx,
    locale: Locale,
    (tunnel, token): (&str, &PeerToken),
) -> Result<Option<String>, Rejected> {
    named(ctx, tunnel, token)
        .await
        .map_err(|error| Rejected::from(plan_failure(Family::Changes, locale, &error)))
}

/// `POST /ui/r/{router}/vpn/peer/remove?tunnel=&peer=`: removes the peer once its
/// fingerprint is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed fingerprint does not match, 404 for a peer
/// the router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let (tunnel, token) = target(query)?;
    let locale = user.locale();
    removal(&router, &tunnel, &token)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| Ok(key(ctx, locale, (&tunnel, &token)).await?.is_some()),
                async |ctx| {
                    let found = named(ctx, &tunnel, &token).await?;
                    let public_key = found.ok_or(kcc_domain::DomainError::ItemAbsent)?;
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
            ),
        )
        .await
}
