//! Remove server: the DNS servers table opens a confirmation that asks for the server
//! typed back, then removes that one server through the change workflow and reads the
//! servers back.
//!
//! The query names the server's row (protocol, server, and the TLS port or the plain
//! server's domain and interface); a row the router does not list is 404, and so is a
//! confirmation that names another server.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::dns;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    dns_pages::{controls, region},
    dns_read::DnsState,
    dns_servers::{Key, servers},
    flow::Viewer,
    screen::{Answered, Tab, read_back},
};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page_kit::{
        action::{Action, Operation},
        change::Change,
        confirm::{Dialog, Resubmit, TypedNameForm},
        failure::plan_failure,
        family::Family,
        outcome::Outcome,
        request::{Params, missing, shown_query, with_query},
        respond::{self, Answer},
        submit::{self, Invalid, Planned, Submission},
    },
};

/// The audit action of a removal.
const AUDIT: &str = "web.dns_server_remove";

/// `GET /ui/r/{router}/dns/server/remove?protocol=&server=&...`: asks for the server.
///
/// # Errors
///
/// Answers 404 for a malformed row, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let key = Key::from_params(&Params::of(query)).ok_or_else(missing)?;
    let action = operation(&key).open(&state, &user, &router).await?;
    Ok(errors::render(&confirmation(
        action.locale(),
        &router,
        &key,
    )))
}

/// `POST /ui/r/{router}/dns/server/remove?protocol=&server=&...`: removes the server once
/// it is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed server does not match, 404 for a row the
/// router does not list, and what the kit answers when the router or the permission is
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
    let key = Key::from_params(&Params::of(query)).ok_or_else(missing)?;
    let opened = operation(&key).open(&state, &user, &router).await?;
    let locale = opened.locale();
    let (action, found) = listed(opened, &key).await?;
    let checked = if !found || form.name() != key.server() {
        Err(Invalid::at("server", keys::WEB_DNS_ERROR_CHOICE))
    } else if form.confirmed() {
        Ok(key.removal())
    } else {
        Err(Invalid::at("confirm_name", keys::WEB_ADMIN_ERROR_CONFIRM))
    };
    let dialog = RemoveForm(confirmation(locale, &router, &key));
    let params = Params::of(Vec::new());
    let resubmit = Resubmit::new(address(&router, &key), "#page-outcome");
    Ok(Submission::new(action, &params, dialog, resubmit)
        .landing_in("#page-outcome")
        .submit(
            |_values| checked,
            async |change, ctx| {
                let operation = dns::plan_change(ctx, &change)?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| {
                let viewer = Viewer::new(&router, locale, controls(ctx, &user, &router))
                    .with_table_query(shown_query(&headers));
                read_back(region(ctx, Tab::Servers, &viewer).await)
            },
        )
        .await)
}

/// The removal of a server of `key`'s protocol, audited as [`AUDIT`]: the operation that
/// adds such servers, with its permission.
const fn operation(key: &Key) -> Operation {
    Operation::write(&dns::DESCRIPTOR, key.operation(), AUDIT)
}

/// `action` again, and whether the router lists the server of `key`.
///
/// # Errors
///
/// Answers the audited failure when the servers cannot be read.
// NOT cancel-safe: an abandoned append may still be written.
async fn listed<'call>(action: Action<'call>, key: &Key) -> Result<(Action<'call>, bool), Answer> {
    let locale = action.locale();
    let ctx = action.context().await?;
    match DnsState::read(&ctx).await {
        Ok(state) => {
            let found = servers(&state).iter().any(|server| server.key() == key);
            Ok((action, found))
        }
        Err(error) => {
            let failure = plan_failure(Family::Changes, locale, &error);
            action.abandon(failure.audit()).await;
            Err(Answered::new(Outcome::failed(failure), locale)
                .respond()
                .into())
        }
    }
}

/// The typed confirmation as the removal's form: a mistyped server is shown in it, a
/// server the router does not list is 404.
struct RemoveForm(Dialog);

impl submit::Form for RemoveForm {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        let Self(mut dialog) = self;
        for (field, rule) in invalid.into_findings() {
            if field != "confirm_name" {
                return missing().into_response();
            }
            dialog.set_error(tr(locale, rule, None));
        }
        respond::in_dialog(respond::unprocessable(&dialog))
    }
}

/// The address of the removal of `key` on `router`.
fn address(router: &str, key: &Key) -> String {
    let pairs = key.pairs();
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    with_query(&format!("/ui/r/{router}/dns/server/remove"), &borrowed)
}

/// The typed confirmation removing the server of `key` from `router`.
fn confirmation(locale: Locale, router: &str, key: &Key) -> Dialog {
    Dialog::typed_name(
        locale,
        address(router, key),
        key.server(),
        (
            keys::WEB_DNS_SERVER_REMOVE_TITLE,
            keys::WEB_DNS_SERVER_REMOVE_TEXT,
        ),
    )
}
