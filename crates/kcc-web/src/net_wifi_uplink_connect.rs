//! Connect a station to a provider's Wi-Fi network on the Wi-Fi page.
//!
//! The dialog takes the station, the network name, its security, its password and the
//! provider's name. The Wi-Fi domain builds the connection, verifies it and brings it up, and
//! clears it again when that fails; every rule on a value is the domain's, so the page, the
//! command line and the tools share it.
//!
//! The password is typed twice in write-only fields: it never shows a value, travels only in
//! the form body into a `SecretString` and reaches the router through the Wi-Fi domain's plan.

use core::slice;

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::{
    self,
    uplink::{self, add::UplinkAddError},
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{unread, unread_change},
    net_pages::{Call, Tab},
    net_wifi,
    net_wifi_network_add::Noted,
    net_wifi_uplink_draft::{Draft, free},
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::Params,
        respond::Answer,
        submit::{
            Invalid, Planned, Submission,
            rejected::Rejected,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::{Entry, REPEAT, SECRET, entry},
};

/// Connecting a station, audited as `web.wifi_uplink_connect`.
const CONNECT: Operation = Operation::write(
    &wifi::DESCRIPTOR,
    "uplink_connect",
    "web.wifi_uplink_connect",
);

/// The workflow error that stopped the connection of `station`, shown with the sentence that
/// says what the router holds.
fn connect_failure(station: &ObjectName, error: UplinkAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, station.as_str())));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `GET /ui/r/{router}/wifi/uplink-connect`: the Connect dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn connect_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = CONNECT.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let rows = uplink::read(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    Ok(Draft::opening()
        .form(&router, action.locale(), &free(&rows))
        .show())
}

/// `POST /ui/r/{router}/wifi/uplink-connect`: checks the values, plans the connection with the
/// Wi-Fi domain and makes it: built and verified first, brought up second, cleared again on
/// failure.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn connect(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let password = match entry(&mut form) {
        Entry::New(secret) => Ok(secret),
        Entry::Mismatch => Err(Invalid::at(REPEAT, keys::WEB_SECRET_MISMATCH)),
        Entry::Keep => Err(Invalid::at(SECRET, keys::WEB_WIFI_NETWORK_PSK_RULE)),
    };
    let params = Params::new(Vec::new(), form);
    let draft = Draft::from_params(&params);
    let action = CONNECT.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let stations = match uplink::read(&reading).await {
        Ok(found) => free(&found),
        Err(error) => return Err(unread_change(action, &error).await),
    };
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/wifi/uplink-connect"),
        "#page-outcome",
    );
    Ok(Submission::new(
        action,
        &params,
        Noted::new(draft.form(&router, locale, &stations)),
        resubmit,
    )
    .refreshing_after_failure()
    .submit_reading(
        async |_params, domain| {
            let listed = match uplink::read(domain).await {
                Ok(found) => free(&found),
                Err(error) => {
                    return Err(Rejected::Failed(
                        domain_problem(&error).failure(locale, "unreachable"),
                    ));
                }
            };
            draft
                .check(password, &listed)
                .map_err(|problems| Rejected::Invalid(Invalid::from(problems)))
        },
        async |spec, domain| {
            let operation = uplink::plan_connect(domain, &spec).await?;
            Ok(Planned::reporting(
                slice::from_ref(&operation),
                move |changes, context| {
                    Box::pin(async move {
                        match uplink::apply_connect(changes, context, &spec).await {
                            Ok(result) => Ok(Applied::Cli {
                                unsaved: result.unsaved,
                                responses: result.responses,
                            }),
                            Err(error) => Err(connect_failure(&spec.station, error, locale)),
                        }
                    })
                },
            ))
        },
        async |domain| net_wifi::refreshed(call, domain).await,
    )
    .await)
}
