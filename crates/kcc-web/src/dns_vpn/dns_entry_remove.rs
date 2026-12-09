//! Remove a static record, a domain list, one list entry or a route by domain list.
//!
//! The records, lists and routes tabs open a confirmation that asks for the record's
//! domain, the list's name or the entry's domain typed back, then remove that one entry
//! through the change workflow and read the tab back.
//!
//! The route segment names the kind and the query the entry's key; an entry the router
//! does not list is 404, and so is a confirmation that names another entry.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::dns;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    dns_entry_target::Target,
    dns_pages::{controls, region},
    dns_read::DnsState,
    flow::Viewer,
    screen::{Answered, read_back},
};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page_kit::{
        action::Action,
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

/// `GET /ui/r/{router}/dns/remove/{what}?...`: asks for the entry's name.
///
/// # Errors
///
/// Answers 404 for a malformed entry, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, what)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let target = Target::from_params(&what, &Params::of(query)).ok_or_else(missing)?;
    let action = target.operation().open(&state, &user, &router).await?;
    Ok(errors::render(&confirmation(
        action.locale(),
        &router,
        &target,
    )))
}

/// `POST /ui/r/{router}/dns/remove/{what}?...`: removes the entry once its name is typed
/// back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for an entry the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path((router, what)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let target = Target::from_params(&what, &Params::of(query)).ok_or_else(missing)?;
    let opened = target.operation().open(&state, &user, &router).await?;
    let locale = opened.locale();
    let (action, found) = listed(opened, &target).await?;
    let checked = if !found || form.name() != target.typed() {
        Err(Invalid::at("entry", keys::WEB_DNS_ERROR_CHOICE))
    } else if form.confirmed() {
        Ok(target.removal())
    } else {
        Err(Invalid::at("confirm_name", keys::WEB_ADMIN_ERROR_CONFIRM))
    };
    let dialog = RemoveForm(confirmation(locale, &router, &target));
    let params = Params::of(Vec::new());
    let resubmit = Resubmit::new(address(&router, &target), "#page-outcome");
    let tab = target.tab();
    Ok(Submission::new(action, &params, dialog, resubmit)
        .landing_in("#page-outcome")
        .submit(
            |_values| checked,
            async |change, ctx| {
                let operation = dns::listed::plan(ctx, &change).await?;
                let request = dns::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| {
                let viewer = Viewer::new(&router, locale, controls(ctx, &user, &router))
                    .with_table_query(shown_query(&headers));
                read_back(region(ctx, tab, &viewer).await)
            },
        )
        .await)
}

/// `action` again, and whether the router lists the entry of `target`.
///
/// # Errors
///
/// Answers the audited failure when the DNS entries cannot be read.
// NOT cancel-safe: an abandoned append may still be written.
async fn listed<'call>(
    action: Action<'call>,
    target: &Target,
) -> Result<(Action<'call>, bool), Answer> {
    let locale = action.locale();
    let ctx = action.context().await?;
    match DnsState::read(&ctx)
        .await
        .and_then(|state| target.listed(&state))
    {
        Ok(found) => Ok((action, found)),
        Err(error) => {
            let failure = plan_failure(Family::Changes, locale, &error);
            action.abandon(failure.audit()).await;
            Err(Answered::new(Outcome::failed(failure), locale)
                .respond()
                .into())
        }
    }
}

/// The typed confirmation as the removal's form: a mistyped name is shown in it, an entry
/// the router does not list is 404.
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

/// The address of the removal of `target` on `router`.
fn address(router: &str, target: &Target) -> String {
    with_query(&target.path(router), &target.pairs())
}

/// The typed confirmation removing `target` from `router`.
fn confirmation(locale: Locale, router: &str, target: &Target) -> Dialog {
    let (_, title, text) = target.texts();
    Dialog::typed_name(
        locale,
        address(router, target),
        target.typed(),
        (title, text),
    )
}
