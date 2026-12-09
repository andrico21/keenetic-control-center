//! The dialogs and the changes of the two pages: `GET` opens the dialog of a change, `POST`
//! checks it, plans it with the `ntce` domain, runs it and answers with its outcome and the
//! page's region read back.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use fluent_bundle::FluentArgs;
use kcc_domain::{ChangeOp, DomainError, ntce};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{
    dialogs,
    form::{self, Choices},
    op::Op,
    profile_add,
};
use crate::{
    WebState,
    authz::CurrentUser,
    markup::Rendered,
    net_change,
    net_pages::Call,
    page_kit::{
        change::Change,
        confirm::{Ask, Dialog, Resubmit, Words},
        outcome::{Failure, Outcome},
        request::{Params, missing},
        respond::Answer,
        submit::{
            Form as SubmittedForm, Formless, Invalid, Planned, Submission, unplanned::Unplanned,
        },
    },
};

/// The words of the confirmation of `op`, for the item `params` name.
fn words(op: Op, locale: Locale, params: &Params) -> Option<Words> {
    let named = |key: MessageKey, name: &str| {
        let mut args = FluentArgs::new();
        args.set("name", name.to_owned());
        tr(locale, key, Some(&args))
    };
    let confirm = tr(locale, keys::WEB_KIT_CONFIRM, None);
    let remove = tr(locale, keys::WEB_OPTIONS_REMOVE, None);
    let on = params.text("on") == "1";
    let required = |name: &str| (!params.text(name).is_empty()).then(|| params.text(name));
    Some(match op {
        Op::Qos => Words::new(
            tr(
                locale,
                if on {
                    keys::WEB_NTCE_DIALOG_QOS_ON_TITLE
                } else {
                    keys::WEB_NTCE_DIALOG_QOS_OFF_TITLE
                },
                None,
            ),
            tr(locale, keys::WEB_NTCE_DIALOG_QOS_TEXT, None),
            confirm,
        ),
        Op::Flag => {
            let label = match required("flag")? {
                "memory-watcher" => keys::WEB_NTCE_FLAG_MEMORY_WATCHER,
                "debug" => keys::WEB_NTCE_FLAG_DEBUG,
                _ => return None,
            };
            Words::new(
                named(
                    if on {
                        keys::WEB_NTCE_DIALOG_FLAG_ON_TITLE
                    } else {
                        keys::WEB_NTCE_DIALOG_FLAG_OFF_TITLE
                    },
                    &tr(locale, label, None),
                ),
                tr(locale, keys::WEB_NTCE_DIALOG_FLAG_TEXT, None),
                confirm,
            )
        }
        Op::PriorityReset => Words::new(
            named(keys::WEB_NTCE_DIALOG_RESET_TITLE, required("category")?),
            tr(locale, keys::WEB_NTCE_DIALOG_RESET_TEXT, None),
            confirm,
        ),
        Op::UpstreamRemove => Words::new(
            named(
                keys::WEB_NTCE_DIALOG_UPSTREAM_REMOVE_TITLE,
                &format!("{} {}", required("interface")?, required("direction")?),
            ),
            tr(locale, keys::WEB_NTCE_DIALOG_UPSTREAM_REMOVE_TEXT, None),
            remove,
        ),
        Op::ProfileRemove => Words::new(
            named(
                keys::WEB_NTCE_DIALOG_PROFILE_REMOVE_TITLE,
                required("name")?,
            ),
            tr(locale, keys::WEB_NTCE_DIALOG_PROFILE_REMOVE_TEXT, None),
            remove,
        ),
        Op::AssignHostRemove => Words::new(
            named(keys::WEB_NTCE_DIALOG_UNASSIGN_TITLE, required("mac")?),
            tr(locale, keys::WEB_NTCE_DIALOG_UNASSIGN_TEXT, None),
            remove,
        ),
        Op::AssignInterfaceRemove => Words::new(
            named(keys::WEB_NTCE_DIALOG_UNASSIGN_TITLE, required("interface")?),
            tr(locale, keys::WEB_NTCE_DIALOG_UNASSIGN_TEXT, None),
            remove,
        ),
        Op::Priority
        | Op::Upstream
        | Op::ProfileAdd
        | Op::ProfileEdit
        | Op::AssignHost
        | Op::AssignInterface => return None,
    })
}

/// `GET /ui/r/{router}/ntce/{op}`: the dialog of a change, naming the item in the query.
///
/// # Errors
///
/// Answers 404 for a change the pages do not have or an item the query does not name, and
/// what the kit answers when the router or the permission is missing.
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
    let action = op.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    if op.is_form() {
        let choices = Choices::read(&action.context().await?).await;
        return Ok(dialogs::build(op, &router, locale, &params, &choices).show());
    }
    let words = words(op, locale, &params).ok_or_else(missing)?;
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/ntce/{slug}")),
        "#page-outcome",
    );
    Ok(Dialog::new(locale, words, resubmit)
        .asking(Ask::Button)
        .show())
}

/// A submission of an item the router must list: an item it does not list is 404 and nothing is
/// sent; every other answer is the form's own.
struct Listed<F>(F);

impl<F: SubmittedForm> SubmittedForm for Listed<F> {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        self.0.answer_invalid(invalid, locale)
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        self.0.answer_refused(failure, locale)
    }

    // NOT cancel-safe: it hands any other refusal to the form's own answer, which may sign in
    // first, and a sign-in dropped mid-way can leave an orphaned router session.
    async fn answer_unplanned(self, unplanned: Unplanned<'_>, locale: Locale) -> Response {
        if matches!(unplanned.error(), DomainError::ItemAbsent) {
            missing().into_response()
        } else {
            self.0.answer_unplanned(unplanned, locale).await
        }
    }

    fn answer_changed(
        self,
        outcome: Outcome,
        refreshed: Option<Rendered>,
        locale: Locale,
    ) -> Response {
        self.0.answer_changed(outcome, refreshed, locale)
    }
}

/// The change planned as the one change the workflow runs.
///
/// # Errors
///
/// Returns the plan's line that cannot be read back.
fn planned(operation: ChangeOp) -> Result<Planned, DomainError> {
    let request = ntce::change_request(&operation)?;
    Ok(Planned::of(&[operation], Change::Cli(request)))
}

/// Checks, plans and runs the change `op` that `submission` carries.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
async fn submit<F>(op: Op, submission: Submission<'_, F>, call: Call<'_>) -> Response
where
    F: SubmittedForm,
{
    submission
        .submit(
            |typed| form::check(op, typed),
            async |chosen, domain| planned(chosen.plan(domain).await?),
            async |domain| net_change::refreshed(call, domain).await,
        )
        .await
}

/// `POST /ui/r/{router}/ntce/{op}`: checks the change, plans it with the `ntce` domain and runs
/// it, then answers with its outcome and the page's region.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, 404 for a change the
/// pages do not have or an item the router does not list, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(super) async fn change(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let op = Op::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, pairs);
    if op == Op::ProfileAdd {
        let call = Call::new(&state, &user, &router, &headers).on(op.tab());
        return profile_add::add(call, &params).await;
    }
    let action = op.operation().open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/ntce/{slug}")),
        "#page-outcome",
    );
    let call = Call::new(&state, &user, &router, &headers).on(op.tab());
    if op.is_form() {
        let choices = Choices::read(&action.context().await?).await;
        let dialog =
            dialogs::build(op, &router, action.locale(), &params, &choices).values(&params);
        Ok(submit(op, Submission::new(action, &params, dialog, resubmit), call).await)
    } else {
        let removal = Listed(Formless);
        Ok(submit(
            op,
            Submission::new(action, &params, removal, resubmit),
            call,
        )
        .await)
    }
}
