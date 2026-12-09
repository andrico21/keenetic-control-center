//! The dynamic DNS page's Add profile dialog and its submission.
//!
//! Adding sends the profile one option at a time, sets it going last and removes it again
//! when a change fails.

use core::slice;

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    dyndns::{self, add::AddError, create::ProfileSpec, values::ProfileName},
};
use kcc_i18n::{bundle::tr_named, locale::Locale};

use super::{
    ddns::Viewer,
    ddns_forms::{Draft, parse},
    ddns_parsed::{Parsed, Services, Wanted},
};
use crate::{
    WebState,
    authz::CurrentUser,
    clients_pages::answer,
    markup::Rendered,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::FormDialog,
        outcome::{Failure, Outcome},
        request::{Params, missing, shown_query},
        respond::Answer,
        submit::{
            self, Invalid, Planned, Submission,
            rejected::Rejected,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::entry,
};

/// Adding a profile, audited as `web.ddns_add`.
const ADD: Operation = Operation::write(&dyndns::DESCRIPTOR, "create", "web.ddns_add");

/// A dialog that answers a change that ran with the note of its work beside the outcome.
pub(super) struct Noted(FormDialog);

impl Noted {
    /// The dialog `dialog`, answering a change with its note.
    pub(super) const fn new(dialog: FormDialog) -> Self {
        Self(dialog)
    }
}

impl submit::Form for Noted {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        submit::Form::answer_invalid(self.0, invalid, locale)
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        submit::Form::answer_refused(self.0, failure, locale)
    }

    fn answer_changed(
        self,
        outcome: Outcome,
        refreshed: Option<Rendered>,
        locale: Locale,
    ) -> Response {
        answer(outcome, refreshed, locale)
    }
}

/// The profile a request's query names.
///
/// # Errors
///
/// Answers 404 when the query names none, or names one that is not a profile name.
pub(super) fn named(query: &[(String, String)]) -> Result<ProfileName, Answer> {
    ProfileName::parse(Params::of(query.to_vec()).text("name")).ok_or_else(missing)
}

/// The workflow error that stopped the addition of the profile `name`, shown with the
/// sentence that says what the router holds.
fn add_failure(name: &ProfileName, error: AddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, name.as_str())));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `GET /ui/r/{router}/system/ddns/add`: the Add profile dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn add_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let services = Services::read(&domain).await;
    Ok(Draft::opening()
        .form((&router, action.locale()), &services, false)
        .show())
}

/// `POST /ui/r/{router}/system/ddns/add`: checks the new profile, plans it with the dynamic
/// DNS domain and adds it: option by option, the service last, removed again on failure.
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
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let password = entry(&mut form);
    let params = Params::new(Vec::new(), form);
    let draft = Draft::from_params(&params);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let services = Services::read(&reading).await;
    let viewer = Viewer::new(&user, &router, shown_query(&headers));
    let resubmit = Resubmit::new(format!("/ui/r/{router}/system/ddns/add"), "#page-outcome");
    let dialog = draft.form((&router, locale), &services, false);
    Ok(
        Submission::new(action, &params, Noted::new(dialog), resubmit)
            .refreshing_after_failure()
            .submit_reading(
                async |_params, _domain| {
                    parse::checked(&draft, password, None).map_err(Rejected::Invalid)
                },
                async |parsed, domain| {
                    let spec = spec_of(parsed)?;
                    let operation = dyndns::plan_create(domain, &spec).await?;
                    let name = spec.name.clone();
                    Ok(Planned::reporting(
                        slice::from_ref(&operation),
                        move |changes, context| {
                            Box::pin(async move {
                                match dyndns::apply_create(changes, context, &spec).await {
                                    Ok(result) => Ok(Applied::Done {
                                        unsaved: result.unsaved,
                                    }),
                                    Err(error) => Err(add_failure(&name, error, locale)),
                                }
                            })
                        },
                    ))
                },
                async |domain| viewer.refreshed(domain).await,
            )
            .await,
    )
}

/// The profile the checked values of an Add dialog describe.
///
/// # Errors
///
/// [`DomainError::InvalidCliToken`] when a value the dialog accepted is missing: a bug.
fn spec_of(parsed: Parsed) -> Result<ProfileSpec, DomainError> {
    let (Wanted::Set(service), Some(domain)) = (parsed.service, parsed.domain) else {
        return Err(DomainError::InvalidCliToken);
    };
    let mut spec = ProfileSpec::new(parsed.name, service, domain);
    if let Some(user) = parsed.username {
        spec = spec.with_account(user, parsed.password);
    }
    if let Some(url) = parsed.url {
        spec = spec.with_url(url);
    }
    if parsed.send_address {
        spec = spec.with_send_address();
    }
    if let Wanted::Set(interval) = parsed.interval {
        spec = spec.with_update_interval(interval);
    }
    Ok(spec)
}
