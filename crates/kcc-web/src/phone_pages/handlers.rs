//! The dialogs and the changes of the telephony pages.
//!
//! `GET` opens the dialog of a change, `POST`
//! checks it, plans it with the `nvox` domain, runs it and answers with its outcome and the page's
//! region read back.

use core::slice;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_app::workflow::WorkflowError;
use kcc_domain::{ChangeOp, DomainError, nvox};
use kcc_i18n::{
    bundle::{MessageKey, tr, tr_named},
    keys,
    locale::Locale,
};
use secrecy::SecretString;

use super::{
    filter_form,
    form::{self, Chosen},
    op::{Op, tab_of},
    wrap::{Listed, Noted},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change,
    net_pages::Call,
    page_kit::{
        change::{Applied, Change},
        confirm::{Ask, Dialog, Resubmit, Words},
        request::{Params, missing},
        respond::Answer,
        submit::{
            self, Formless, Planned, Submission,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::{Entry, entry},
};

/// The words of the confirmation of the confirm-only change `op`, for what `params` name.
fn words(op: Op, locale: Locale, params: &Params) -> Option<Words> {
    let named = |key: MessageKey, name: &str| {
        let mut args = FluentArgs::new();
        args.set("option", name.to_owned());
        args.set("name", name.to_owned());
        tr(locale, key, Some(&args))
    };
    let confirm = tr(locale, keys::WEB_KIT_CONFIRM, None);
    let remove = tr(locale, keys::WEB_OPTIONS_REMOVE, None);
    let text = tr(locale, keys::WEB_NVOX_DIALOG_TEXT, None);
    Some(match op {
        Op::Set => Words::new(
            named(
                keys::WEB_NVOX_DIALOG_SWITCH_ON_TITLE,
                &form::option(params)?.name(),
            ),
            text,
            confirm,
        ),
        Op::Reset => {
            let spec = form::option(params)?;
            let title = if spec.is_switch() {
                keys::WEB_NVOX_DIALOG_SWITCH_OFF_TITLE
            } else {
                keys::WEB_NVOX_DIALOG_RESET_TITLE
            };
            Words::new(named(title, &spec.name()), text, confirm)
        }
        Op::LineRemove => Words::new(
            named(keys::WEB_NVOX_DIALOG_LINE_REMOVE_TITLE, params.text("item")),
            tr(locale, keys::WEB_NVOX_DIALOG_LINE_REMOVE_TEXT, None),
            remove,
        ),
        Op::HistoryClear => Words::new(
            tr(locale, keys::WEB_NVOX_DIALOG_HISTORY_CLEAR_TITLE, None),
            tr(locale, keys::WEB_NVOX_DIALOG_HISTORY_CLEAR_TEXT, None),
            confirm,
        ),
        Op::FilterRemove => {
            let mut args = FluentArgs::new();
            args.set(
                "option",
                tr(locale, filter_form::list(params)?.label(), None),
            );
            Words::new(
                tr(
                    locale,
                    keys::WEB_NVOX_DIALOG_FILTER_REMOVE_TITLE,
                    Some(&args),
                ),
                tr(locale, keys::WEB_NVOX_DIALOG_FILTER_REMOVE_TEXT, None),
                remove,
            )
        }
        Op::LineAdd | Op::FilterAdd | Op::FilterEdit => return None,
    })
}

/// Whether `op` is a filter change whose request names no list the router's words know.
fn filter_without_list(op: Op, params: &Params) -> bool {
    matches!(op, Op::FilterAdd | Op::FilterEdit | Op::FilterRemove)
        && filter_form::list(params).is_none()
}

/// `GET /ui/r/{router}/nvox/{op}`: the dialog of a change, naming what it changes in the query.
///
/// # Errors
///
/// Answers 404 for a change the pages do not have or an option the query does not name, and what
/// the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(super) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let op = Op::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, Vec::new());
    if matches!(op, Op::Set | Op::Reset) && form::option(&params).is_none() {
        return Err(missing());
    }
    if filter_without_list(op, &params) {
        return Err(missing());
    }
    let action = op.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    if form::is_form(op, &params) {
        let catalog = action.context().await?.catalog;
        return Ok(form::build(op, (&router, locale), &params, &catalog).show());
    }
    let words = words(op, locale, &params).ok_or_else(missing)?;
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/nvox/{slug}")),
        "#page-outcome",
    );
    Ok(Dialog::new(locale, words, resubmit)
        .asking(Ask::Button)
        .show())
}

/// The workflow error that stopped the addition of the line `id`, shown with the sentence that says
/// what the router holds.
fn add_failure(id: &str, error: nvox::sip_add::LineAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, id)));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// The change planned as the one change the workflow runs.
///
/// # Errors
///
/// Returns the plan's line that cannot be read back.
fn planned(operation: ChangeOp) -> Result<Planned, DomainError> {
    let request = nvox::change_request(&operation)?;
    Ok(Planned::of(&[operation], Change::Cli(request)))
}

/// Checks, plans and runs the change `op` that `submission` carries, with the credential of its form.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
async fn submit<F>(
    op: Op,
    submission: Submission<'_, F>,
    (call, secret): (Call<'_>, Option<SecretString>),
) -> Response
where
    F: submit::Form,
{
    submission
        .submit(
            |typed| form::check(op, typed, secret),
            async |chosen: Chosen, domain| planned(chosen.plan(domain).await?),
            async |domain| net_change::refreshed(call, domain).await,
        )
        .await
}

/// `POST /ui/r/{router}/nvox/{op}`: checks the change, plans it with the `nvox` domain and runs it,
/// then answers with its outcome and the page's region.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, 404 for a change the
/// pages do not have or an item the router does not list, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(super) async fn change(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(mut pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let op = Op::from_slug(&slug).ok_or_else(missing)?;
    let typed = entry(&mut pairs);
    let params = Params::new(query, pairs);
    if matches!(op, Op::Set | Op::Reset) && form::option(&params).is_none() {
        return Err(missing());
    }
    if filter_without_list(op, &params) {
        return Err(missing());
    }
    let action = op.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/nvox/{slug}")),
        "#page-outcome",
    );
    let call = Call::new(&state, &user, &router, &headers).on(tab_of(params.text("page")));
    let secret = match typed {
        Entry::New(secret) => Some(secret),
        Entry::Keep | Entry::Mismatch => None,
    };
    if op == Op::LineAdd {
        let catalog = action.context().await?.catalog;
        let dialog = form::build(op, (&router, locale), &params, &catalog).values(&params);
        return Ok(Submission::new(action, &params, Noted(dialog), resubmit)
            .refreshing_after_failure()
            .submit(
                |entered| form::line_spec(entered, secret),
                async |line, domain| {
                    let operation = nvox::plan_line_add(domain, &line).await?;
                    Ok(Planned::reporting(
                        slice::from_ref(&operation),
                        move |changes, context| {
                            Box::pin(async move {
                                match nvox::apply_line_add(changes, context, &line).await {
                                    Ok(result) => Ok(Applied::Cli {
                                        unsaved: result.unsaved,
                                        responses: result.responses,
                                    }),
                                    Err(error) => Err(add_failure(&line.id, error, locale)),
                                }
                            })
                        },
                    ))
                },
                async |domain| net_change::refreshed(call, domain).await,
            )
            .await);
    }
    if form::is_form(op, &params) {
        let catalog = action.context().await?.catalog;
        let dialog = form::build(op, (&router, locale), &params, &catalog).values(&params);
        Ok(submit(
            op,
            Submission::new(action, &params, Listed(dialog), resubmit),
            (call, secret),
        )
        .await)
    } else {
        let removal = Listed(Formless);
        Ok(submit(
            op,
            Submission::new(action, &params, removal, resubmit),
            (call, secret),
        )
        .await)
    }
}
