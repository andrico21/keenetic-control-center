//! The Host-Uniq dialog of a PPPoE connection on the internet page.
//!
//! The value is checked with the WAN domain's own rule before anything is sent, and a blank
//! value clears the tag. A change on the connection kcc reaches the router through is a
//! management change: the page asks for confirmation and the domain's recovery timer runs.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::wan::{self, host_uniq};
use kcc_i18n::keys;

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{Subject, refreshed, unread},
    net_pages::{Call, Tab},
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        form::{FormDialog, Input},
        request::Params,
        respond::Answer,
        submit::{Invalid, Planned, Submission},
    },
};

/// Setting or clearing the tag, audited as `web.wan_host_uniq`.
const HOST_UNIQ: Operation = Operation::write(&wan::DESCRIPTOR, "host_uniq", "web.wan_host_uniq");

/// The dialog for `subject` showing `value`.
fn form(subject: Subject<'_>, value: String) -> FormDialog {
    FormDialog::network(
        subject.locale(),
        subject.title(keys::WEB_INTERNET_HOST_UNIQ_TITLE),
        subject.url("internet/host-uniq", &[]),
    )
    .with_input(
        Input::new("value", keys::WEB_INTERNET_HOST_UNIQ, value)
            .max_chars(host_uniq::MAX_DIGITS)
            .optional()
            .rule(keys::WEB_INTERNET_HOST_UNIQ_ERROR)
            .help(keys::WEB_INTERNET_HOST_UNIQ_HELP),
    )
}

/// `GET /ui/r/{router}/internet/host-uniq?name=`: the dialog, showing the tag the connection
/// sets.
///
/// # Errors
///
/// Answers 404 for a missing connection name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = HOST_UNIQ.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let rows = host_uniq::read(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let current = rows
        .into_iter()
        .find(|row| row.id == name.as_str())
        .and_then(|row| row.host_uniq);
    let subject = Subject::new(&router, &name, action.locale());
    Ok(form(subject, current.unwrap_or_default()).show())
}

/// `POST /ui/r/{router}/internet/host-uniq?name=`: checks the value, plans it with the WAN
/// domain and runs it.
///
/// # Errors
///
/// Answers the dialog with its field error (422) when the value is invalid, 404 for a missing
/// connection name, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form_fields): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form_fields);
    let name = params.object("name")?;
    let action = HOST_UNIQ.open(&state, &user, &router).await?;
    let subject = Subject::new(&router, &name, action.locale());
    let dialog = form(subject, params.text("value").to_owned()).refusing_at("value");
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Internet);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/internet/host-uniq")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .submit(
            |submitted| {
                let typed = submitted.text("value").trim();
                if typed.is_empty() {
                    Ok(None)
                } else if host_uniq::is_valid(typed) {
                    Ok(Some(typed.to_owned()))
                } else {
                    Err(Invalid::at("value", keys::WEB_INTERNET_HOST_UNIQ_ERROR))
                }
            },
            async |tag: Option<String>, domain| {
                let operation = host_uniq::plan(domain, name.as_str(), tag.as_deref()).await?;
                let request = wan::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}
