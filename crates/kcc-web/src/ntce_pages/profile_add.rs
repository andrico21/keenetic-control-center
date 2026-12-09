//! Adding an application filter profile from the dialog.
//!
//! The profile is built and read back first and switched on second, and it is removed again
//! when a change fails and the profile still holds what the addition set; the outcome says
//! what is left on the router.

use core::slice;

use axum::response::Response;
use kcc_app::workflow::WorkflowError;
use kcc_domain::ntce::{
    self,
    profile::ProfileKind,
    profile_add::{ProfileAddError, ProfileSpec},
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_rci::ObjectName;

use super::{dialogs, form::Choices, op::Op};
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
            self, Invalid, Planned, Submission,
            work::{Report, Stopped},
        },
    },
};

/// The Create rule dialog, answering a change that ran with the note of its work beside the
/// outcome: what the router holds after a failed addition.
struct Noted(FormDialog);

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

/// The words of a list of rules typed in one field, split at white space and commas.
fn words(text: &str) -> Vec<String> {
    text.split(|character: char| character.is_whitespace() || character == ',')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The profile the submitted `params` describe; the values are only parsed here, and the
/// domain's planner refuses what is not valid before anything is sent.
///
/// # Errors
///
/// Returns the field and rule of a value that is not of the kind the field takes.
fn spec(params: &Params) -> Result<ProfileSpec, Invalid> {
    let name = params.text("name").trim();
    if name.is_empty() {
        return Err(Invalid::at("name", keys::WEB_NTCE_FIELD_NAME_ERROR));
    }
    let kind = ProfileKind::from_word(params.text("kind"))
        .ok_or_else(|| Invalid::at("kind", keys::WEB_NTCE_FIELD_NAME_ERROR))?;
    let mut spec = ProfileSpec::new(name.to_owned(), kind);
    let description = params.text("description").trim();
    spec.description = (!description.is_empty()).then(|| description.to_owned());
    let schedule = params.text("schedule").trim();
    spec.schedule = if schedule.is_empty() {
        None
    } else {
        Some(
            schedule
                .parse::<ObjectName>()
                .map_err(|_error| Invalid::at("schedule", keys::WEB_NTCE_FIELD_NAME_ERROR))?,
        )
    };
    spec.applications = words(params.text("applications"));
    spec.groups = words(params.text("groups"));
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

/// `POST /ui/r/{router}/ntce/profile-add`: checks the new profile, plans it with the `ntce`
/// domain and adds it.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(super) async fn add(call: Call<'_>, params: &Params) -> Result<Response, Answer> {
    let (router, action) = (
        call.router(),
        Op::ProfileAdd
            .operation()
            .open(call.state(), call.user(), call.router())
            .await?,
    );
    let locale = action.locale();
    let choices = Choices::read(&action.context().await?).await;
    let dialog = dialogs::build(Op::ProfileAdd, router, locale, params, &choices).values(params);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/ntce/profile-add")),
        "#page-outcome",
    );
    Ok(Submission::new(action, params, Noted(dialog), resubmit)
        .refreshing_after_failure()
        .submit(
            spec,
            async |spec, domain| {
                let operation = ntce::filter::plan_profile_add(domain, &spec).await?;
                Ok(Planned::reporting(
                    slice::from_ref(&operation),
                    move |changes, context| {
                        Box::pin(async move {
                            match ntce::filter::apply_profile_add(changes, context, &spec).await {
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
