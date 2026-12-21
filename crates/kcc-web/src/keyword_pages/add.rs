//! Adding a keyword filter profile from the dialog.
//!
//! The profile is built and read back first and switched on second, and it is removed again when
//! a change fails and the profile still holds what the addition set; the outcome says what is
//! left on the router.

use core::slice;

use axum::response::Response;
use kcc_app::workflow::WorkflowError;
use kcc_domain::ntce::keyword::{
    self,
    add::{ProfileAddError, ProfileSpec},
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};

use super::{
    dialogs::{self, Choices},
    form::object,
    handlers::route,
    op::Op,
};
use crate::{
    clients_pages::answer,
    markup::Rendered,
    net_change,
    net_pages::Call,
    page_kit::{
        change::Applied,
        confirm::Resubmit,
        form::FormDialog,
        outcome::{Failure, Outcome},
        request::Params,
        respond::Answer,
        submit::{
            Form as SubmittedForm, Invalid, Planned, Submission,
            work::{Report, Stopped},
        },
    },
};

/// The Create profile dialog, answering a change that ran with the note of its work beside the
/// outcome: what the router holds after a failed addition.
struct Noted(FormDialog);

impl SubmittedForm for Noted {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        SubmittedForm::answer_invalid(self.0, invalid, locale)
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        SubmittedForm::answer_refused(self.0, failure, locale)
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

/// The profile the submitted `params` describe; the values are only parsed here, and the
/// domain's planner refuses what is not valid before anything is sent.
///
/// # Errors
///
/// Returns the field and rule of a value that is not of the kind the field takes.
fn spec(params: &Params) -> Result<ProfileSpec, Invalid> {
    let text = |field: &str| {
        let found = params.text(field).trim();
        (!found.is_empty()).then(|| found.to_owned())
    };
    let name = text("name").ok_or_else(|| Invalid::at("name", keys::WEB_NTCE_FIELD_NAME_ERROR))?;
    let mut spec = ProfileSpec::new(name);
    spec.description = text("description");
    spec.object_group = text("object_group");
    spec.schedule = text("schedule")
        .map(|schedule| {
            object(&schedule)
                .ok_or_else(|| Invalid::at("schedule", keys::WEB_NTCE_FIELD_NAME_ERROR))
        })
        .transpose()?;
    spec.enabled = params.get("enable").is_some_and(|value| !value.is_empty());
    Ok(spec)
}

/// The workflow error that stopped the addition of the profile `name`, shown with the sentence
/// that says what the router holds.
fn add_failure(name: &str, error: ProfileAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, name)));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `POST /ui/r/{router}/filter/keywords/add`: checks the new profile, plans it with the keyword
/// filter planner and adds it.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(super) async fn add(call: Call<'_>, params: &Params) -> Result<Response, Answer> {
    let router = call.router();
    let action = Op::Add
        .operation()
        .open(call.state(), call.user(), router)
        .await?;
    let locale = action.locale();
    let choices = Choices::read(&action.context().await?).await;
    let dialog = dialogs::build(Op::Add, router, locale, params, &choices).values(params);
    let resubmit = Resubmit::new(params.again(&route(router, "add")), "#page-outcome");
    Ok(Submission::new(action, params, Noted(dialog), resubmit)
        .refreshing_after_failure()
        .submit(
            spec,
            async |spec, domain| {
                let operation = keyword::plan_add(domain, &spec).await?;
                Ok(Planned::reporting(
                    slice::from_ref(&operation),
                    move |changes, context| {
                        Box::pin(async move {
                            match keyword::apply_add(changes, context, &spec).await {
                                Ok(result) => Ok(Applied::Cli {
                                    unsaved: result.unsaved,
                                    responses: result.responses,
                                }),
                                Err(error) => Err(add_failure(&spec.name, error, locale)),
                            }
                        })
                    },
                ))
            },
            async |domain| net_change::refreshed(call, domain).await,
        )
        .await)
}
