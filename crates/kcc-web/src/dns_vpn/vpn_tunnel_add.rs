//! Add a tunnel connection on the VPN page.
//!
//! The dialog takes the kind, the name, the server or far end, and what the kind needs: a login
//! and a password for a PPTP, L2TP or SSTP connection, the ends and the number of an IP tunnel.
//! The VPN domain builds the connection down, verifies it, brings it up when asked, and removes
//! it again when a change fails.
//!
//! An OpenVPN or WireGuard connection is made by the router itself from the profile at the
//! address typed in the URL field; an import over a connection of that name asks for the
//! confirmation of a destructive change.
//!
//! The server or far end, the profile URL and the password are typed into write-only fields:
//! they never show a value, travel only in the form body into a `SecretString` and reach the
//! router through the domain's plan.

use core::slice;

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError, RouterCtx, interfaces,
    vpn_clients::{
        self,
        tunnel::{self, TunnelKind, add::TunnelAddError},
    },
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};

use super::{
    screen::read_back,
    vpn_pages::{Spot, region},
    vpn_tunnel_form::{chosen_peer, form, spec},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{unread, unread_change},
    net_wifi_network_add::Noted,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        request::{Params, shown_query},
        respond::Answer,
        submit::{
            Invalid, Planned, Submission,
            rejected::Rejected,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::{Entry, REPEAT, SECRET, entry},
};

/// Adding a connection, audited as `web.vpn_tunnel_add`.
const ADD: Operation =
    Operation::write(&vpn_clients::DESCRIPTOR, "tunnel_add", "web.vpn_tunnel_add");

/// The names of the router's interfaces.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn interface_names(domain: &RouterCtx) -> Result<Vec<String>, DomainError> {
    Ok(interfaces::read_interfaces(domain)
        .await?
        .into_keys()
        .collect())
}

/// The workflow error that stopped the addition of the connection `name`, shown with the
/// sentence that says what the router holds.
fn add_failure(name: &str, error: TunnelAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, name)));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `GET /ui/r/{router}/vpn/tunnel/add`: the Add tunnel dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let names = interface_names(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let opening = Params::of(vec![(
        "kind".to_owned(),
        TunnelKind::Pptp.word().to_owned(),
    )]);
    Ok(form(&opening, &router, action.locale(), &names).show())
}

/// `POST /ui/r/{router}/vpn/tunnel/add`: checks the new connection, plans it with the VPN
/// domain and adds it: built and verified first, brought up second, removed again on failure.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(mut pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let password = match entry(&mut pairs) {
        Entry::New(secret) => Ok(secret),
        Entry::Mismatch => Err(Invalid::at(REPEAT, keys::WEB_SECRET_MISMATCH)),
        Entry::Keep => Err(Invalid::at(SECRET, keys::WEB_VPN_TUNNEL_PASSWORD_RULE)),
    };
    let peer = chosen_peer(&mut pairs);
    let params = Params::new(Vec::new(), pairs);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let names = match interface_names(&reading).await {
        Ok(found) => found,
        Err(error) => return Err(unread_change(action, &error).await),
    };
    let dialog = Noted::new(form(&params, &router, locale, &names));
    let resubmit = Resubmit::new(format!("/ui/r/{router}/vpn/tunnel/add"), "#page-outcome");
    let values = &params;
    Ok(Submission::new(action, &params, dialog, resubmit)
        .refreshing_after_failure()
        .submit_reading(
            async |_params, _domain| {
                spec(values, (peer, password))
                    .map_err(|problems| Rejected::Invalid(Invalid::from(problems)))
            },
            async |spec, domain| {
                let operation = tunnel::plan_add(domain, &spec).await?;
                Ok(Planned::reporting(
                    slice::from_ref(&operation),
                    move |changes, context| {
                        Box::pin(async move {
                            match tunnel::apply_add(changes, context, &spec).await {
                                Ok(result) => Ok(Applied::Cli {
                                    unsaved: result.unsaved,
                                    responses: result.responses,
                                }),
                                Err(error) => Err(add_failure(&spec.id, error, locale)),
                            }
                        })
                    },
                ))
            },
            async |ctx| {
                let viewer = Spot::Tunnels
                    .viewer(ctx, &user, &router)
                    .with_table_query(shown_query(&headers));
                read_back(region(ctx, &Spot::Tunnels, &viewer).await)
            },
        )
        .await)
}
