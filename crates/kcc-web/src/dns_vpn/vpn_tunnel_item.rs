//! A tunnel connection brought up or down and removed, each only when the router lists it under
//! exactly the name the request carries.
//!
//! A write reads the connections again, takes the name from the router's own answer and answers
//! 404 for a name it does not list, so nothing is sent for it and no other connection is ever
//! touched. Removing one is a plain confirmation; the removal is a write like adding one.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::vpn_clients::{
    self,
    tunnel::{self, TunnelSwitch},
};
use kcc_i18n::{bundle::tr, keys};

use super::{
    screen::read_back,
    vpn_pages::{Spot, region},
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

/// A connection on or off, audited as `web.vpn_tunnel_switch`.
const SWITCH: Operation = Operation::write(
    &vpn_clients::DESCRIPTOR,
    "tunnel_switch",
    "web.vpn_tunnel_switch",
);

/// A connection removed, audited as `web.vpn_tunnel_remove`.
const REMOVE: Operation = Operation::write(
    &vpn_clients::DESCRIPTOR,
    "tunnel_remove",
    "web.vpn_tunnel_remove",
);

/// The name a request carries.
///
/// # Errors
///
/// Answers 404 when it carries none.
fn named(values: &Params) -> Result<String, Answer> {
    let name = values.text("tunnel").trim().to_owned();
    if name.is_empty() {
        return Err(missing());
    }
    Ok(name)
}

/// The address of the removal of `name` on `router`.
fn address(router: &str, name: &str) -> String {
    with_query(
        &format!("/ui/r/{router}/vpn/tunnel/remove"),
        &[("tunnel", name)],
    )
}

/// `POST /ui/r/{router}/vpn/tunnel/state`: brings the connection `tunnel` up (`enabled=on`) or
/// down; the fields may come in the query too, as a confirmation sends them again.
///
/// # Errors
///
/// Answers 404 for a name the router does not list or a malformed request, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn switch(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let values = Params::new(query, pairs);
    let name = named(&values)?;
    let switch = match values.text("enabled") {
        "on" => TunnelSwitch::Up,
        "off" => TunnelSwitch::Down,
        _ => return Err(missing()),
    };
    let action = SWITCH.open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        values.again(&format!("/ui/r/{router}/vpn/tunnel/state")),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &values, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, ctx| {
                    let rows = tunnel::read(ctx)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    rows.into_iter()
                        .find(|row| row.id == name)
                        .map(|row| row.id)
                        .ok_or(Rejected::Missing)
                },
                async |listed, ctx| {
                    let operation = tunnel::plan_switch(ctx, &listed, switch).await?;
                    let request = vpn_clients::change_request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| {
                    let viewer = Spot::Tunnels
                        .viewer(ctx, &user, &router)
                        .with_table_query(shown_query(&headers));
                    read_back(region(ctx, &Spot::Tunnels, &viewer).await)
                },
            )
            .await,
    )
}

/// `GET /ui/r/{router}/vpn/tunnel/remove?tunnel=`: asks first.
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
    let name = named(&Params::of(query))?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set("name", name.clone());
    let title = tr(locale, keys::WEB_VPN_TUNNEL_REMOVE_TITLE, Some(&args));
    let url = address(&router, &name);
    Ok(ConfirmDialog::new(locale, title, keys::WEB_VPN_TUNNEL_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/vpn/tunnel/remove?tunnel=`: removes the connection and reads the
/// connections back; the fields may come in the query too, as a confirmation sends them again.
///
/// # Errors
///
/// Answers 404 for a name the router does not list, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let values = Params::new(query, pairs);
    let name = named(&values)?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        values.again(&format!("/ui/r/{router}/vpn/tunnel/remove")),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &values, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, ctx| {
                    let rows = tunnel::read(ctx)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    rows.into_iter()
                        .find(|row| row.id == name)
                        .map(|row| row.id)
                        .ok_or(Rejected::Missing)
                },
                async |listed, ctx| {
                    let operation = tunnel::plan_remove(ctx, &listed).await?;
                    let request = vpn_clients::change_request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| {
                    let viewer = Spot::Tunnels
                        .viewer(ctx, &user, &router)
                        .with_table_query(shown_query(&headers));
                    read_back(region(ctx, &Spot::Tunnels, &viewer).await)
                },
            )
            .await,
    )
}
