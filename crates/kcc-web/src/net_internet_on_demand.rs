//! The connection types on the internet page: one entry per Internet connection, with the
//! dialogs that make it on demand or keep it up, and set how long it tries to connect.
//!
//! A change on the connection kcc reaches the router through is a management change: the page
//! asks for confirmation and the domain's recovery timer runs.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::wan::{self, on_demand, on_demand::ConnectionType};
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
        form::{Choice, FormDialog, Input},
        request::{Params, missing},
        respond::Answer,
        submit::{Invalid, Planned, Submission},
    },
};

/// Switching the connection type, audited as `web.wan_on_demand`.
const TYPE: Operation = Operation::write(&wan::DESCRIPTOR, "on_demand", "web.wan_on_demand");

/// Setting the connect time, audited as `web.wan_on_demand_timeout`.
const TIMEOUT: Operation = Operation::write(
    &wan::DESCRIPTOR,
    "on_demand_timeout",
    "web.wan_on_demand_timeout",
);

/// The row of `name` as the router has it now.
///
/// # Errors
///
/// Answers 404 for a name that is no connection, and the router's failure.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn current(
    state: &WebState,
    user: &CurrentUser,
    (router, operation, name): (&str, &Operation, &str),
) -> Result<ConnectionType, Answer> {
    let action = operation.open(state, user, router).await?;
    let domain = action.context().await?;
    on_demand::read(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?
        .into_iter()
        .find(|row| row.id == name)
        .ok_or_else(missing)
}

/// The dialog of the connection type showing `state`.
fn type_form(subject: Subject<'_>, state: &str) -> FormDialog {
    let locale = subject.locale();
    FormDialog::network(
        locale,
        subject.title(keys::WEB_INTERNET_ON_DEMAND_TYPE_TITLE),
        subject.url("internet/on-demand", &[]),
    )
    .with_input(
        Input::new("type", keys::WEB_INTERNET_ON_DEMAND_TYPE, state.to_owned()).select(vec![
            Choice::word(locale, "always", keys::WEB_INTERNET_ON_DEMAND_ALWAYS),
            Choice::word(locale, "demand", keys::WEB_INTERNET_ON_DEMAND_DEMAND),
        ]),
    )
}

/// The dialog of the connect time showing `seconds`.
fn timeout_form(subject: Subject<'_>, seconds: String) -> FormDialog {
    FormDialog::network(
        subject.locale(),
        subject.title(keys::WEB_INTERNET_ON_DEMAND_TIME_TITLE),
        subject.url("internet/on-demand-timeout", &[]),
    )
    .with_input(
        Input::new("seconds", keys::WEB_INTERNET_ON_DEMAND_TIME, seconds)
            .optional()
            .rule(keys::WEB_INTERNET_ON_DEMAND_TIME_ERROR)
            .help(keys::WEB_INTERNET_ON_DEMAND_TIME_HELP),
    )
}

/// `GET /ui/r/{router}/internet/on-demand?name=`: the dialog of the connection type.
///
/// # Errors
///
/// Answers 404 for a missing or unknown connection, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn type_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let row = current(&state, &user, (&router, &TYPE, name.as_str())).await?;
    let subject = Subject::new(&router, &name, user.locale());
    Ok(type_form(subject, if row.on_demand { "demand" } else { "always" }).show())
}

/// `GET /ui/r/{router}/internet/on-demand-timeout?name=`: the dialog of the connect time.
///
/// # Errors
///
/// Answers as [`type_dialog`] does.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn timeout_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let row = current(&state, &user, (&router, &TIMEOUT, name.as_str())).await?;
    let subject = Subject::new(&router, &name, user.locale());
    let shown = row.timeout.map(|seconds| seconds.to_string());
    Ok(timeout_form(subject, shown.unwrap_or_default()).show())
}

/// `POST /ui/r/{router}/internet/on-demand?name=`: plans the connection type with the WAN
/// domain and runs it.
///
/// # Errors
///
/// Answers 404 for a missing connection name or an unknown choice, and what the kit answers
/// when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set_type(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form_fields): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form_fields);
    let name = params.object("name")?;
    let on = match params.text("type") {
        "demand" => true,
        "always" => false,
        _ => return Err(missing()),
    };
    let action = TYPE.open(&state, &user, &router).await?;
    let subject = Subject::new(&router, &name, action.locale());
    let dialog = type_form(subject, params.text("type"));
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Internet);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/internet/on-demand")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .submit(
            |_submitted| Ok(on),
            async |wanted: bool, domain| {
                let operation = on_demand::plan_enabled(domain, name.as_str(), wanted).await?;
                let request = wan::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}

/// `POST /ui/r/{router}/internet/on-demand-timeout?name=`: checks the time, plans it with the
/// WAN domain and runs it; a blank value returns it to the default.
///
/// # Errors
///
/// Answers the dialog with its field error (422) when the value is invalid, 404 for a missing
/// connection name, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set_timeout(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form_fields): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form_fields);
    let name = params.object("name")?;
    let action = TIMEOUT.open(&state, &user, &router).await?;
    let subject = Subject::new(&router, &name, action.locale());
    let dialog = timeout_form(subject, params.text("seconds").to_owned()).refusing_at("seconds");
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Internet);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/internet/on-demand-timeout")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .submit(
            |submitted| {
                let typed = submitted.text("seconds").trim();
                if typed.is_empty() {
                    return Ok(None);
                }
                typed
                    .parse::<u32>()
                    .ok()
                    .filter(|seconds| {
                        (on_demand::MIN_TIMEOUT..=on_demand::MAX_TIMEOUT).contains(seconds)
                    })
                    .map(|seconds| Some(i64::from(seconds)))
                    .ok_or_else(|| Invalid::at("seconds", keys::WEB_INTERNET_ON_DEMAND_TIME_ERROR))
            },
            async |seconds: Option<i64>, domain| {
                let operation = on_demand::plan_timeout(domain, name.as_str(), seconds).await?;
                let request = wan::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}
