//! The dialogs and changes of the segment options.
//!
//! `GET` opens the dialog of a setting with what the router has, `POST` checks the typed
//! values, plans them with the domain and runs them. A removal asks first and, once confirmed,
//! answers 404 for an item the router does not list, so nothing is sent for it.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::segments::options::{self, model::Options};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{answer, option_fields::Setting, option_forms, segment_options::OptionsRegion};
use crate::{
    WebState,
    authz::CurrentUser,
    markup::Rendered,
    net_change::unread as net_unread,
    page_kit::{
        confirm::Resubmit,
        form::FormDialog,
        outcome::{Failure, Outcome},
        read_failure::domain_problem,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{self, Formless, Invalid, Submission, rejected::Rejected},
    },
    routing_page::reply::{ConfirmDialog, Replying, unread},
};

/// A setting's dialog, answering a change that ran with the note of its work beside the
/// outcome, such as what a failed subnet addition left on the router.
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

/// The address of the removal of `setting` for what `params` name.
fn removal_address(router: &str, setting: Setting, params: &Params) -> String {
    let mut pairs = Vec::new();
    for field in ["name", "kind"] {
        if let Some(value) = params.get(field) {
            pairs.push((field, value));
        }
    }
    with_query(
        &format!("/ui/r/{router}/segments/options/{}", setting.slug()),
        &pairs,
    )
}

/// `GET /ui/r/{router}/segments/options/{setting}[?name=&kind=]`: the dialog of a setting
/// with what the router has now, or a removal's confirmation.
///
/// # Errors
///
/// Answers 404 for a setting the page does not have, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let setting = Setting::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, Vec::new());
    let action = setting.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    if setting.removes() {
        let mut args = FluentArgs::new();
        args.set("name", params.text("name").to_owned());
        let title = tr(locale, setting.removal_title(), Some(&args));
        let url = removal_address(&router, setting, &params);
        return Ok(ConfirmDialog::new(locale, title, keys::WEB_OPTIONS_REMOVE_TEXT, url).show());
    }
    let domain = action.context().await?;
    let current = options::read_options(&domain)
        .await
        .map_err(|error| net_unread(locale, &error))?;
    Ok(option_forms::dialog(setting, (locale, &router), &params, &current).show())
}

/// `POST /ui/r/{router}/segments/options/{setting}`: checks the typed values, plans them with
/// the domain, runs them and reads the options back; a removal's query names the item.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), 404 for a setting the page does not have
/// or an item a removal names that the router does not list, and what the kit answers when
/// the router or the permission is missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn change(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let setting = Setting::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, form);
    let action = setting.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    if setting.removes() {
        let resubmit = Resubmit::new(removal_address(&router, setting, &params), "#page-outcome");
        return Ok(
            Submission::new(action, &params, Replying::new(Formless), resubmit)
                .submit_reading(
                    async |sent, domain| {
                        let current = options::read_options(domain)
                            .await
                            .map_err(|error| unread(locale, &domain_problem(&error)))?;
                        if !setting.lists(&current, sent) {
                            return Err(Rejected::Missing);
                        }
                        setting.check(sent).map_err(|_invalid| Rejected::Missing)
                    },
                    async |checked, domain| checked.plan(domain, locale).await,
                    async |domain| OptionsRegion::read_back(domain, &router, locale).await,
                )
                .await,
        );
    }
    let typed = option_forms::dialog(setting, (locale, &router), &params, &Options::default());
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/segments/options/{}", setting.slug()),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Noted(typed), resubmit)
        .refreshing_after_failure()
        .submit(
            |sent| setting.check(sent),
            async |checked, domain| checked.plan(domain, locale).await,
            async |domain| OptionsRegion::read_back(domain, &router, locale).await,
        )
        .await)
}
