//! Changing who may reach a published entry from the Internet.
//!
//! Every change of what the Internet reaches is a management change: it needs the change's
//! own `Write`, asks first and runs inside the fail-safe timer. A mode is two changes (the
//! entry is protected before it is published), and the page says what is left when one fails.

use core::slice;

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{
        self, AccessMode,
        apply::{AccessError, apply_access},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr, tr_named},
    keys,
    locale::Locale,
};
use kcc_rci::ObjectName;

use super::keendns::Viewer;
use crate::{
    WebState,
    authz::CurrentUser,
    clients_pages::answer,
    markup::Rendered,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        outcome::{Failure, Outcome},
        request::{Params, with_query},
        respond::Answer,
        submit::{
            self, Invalid, Planned, Submission,
            work::{Report, Stopped},
        },
    },
};

/// Changing who may reach an entry, audited as `web.keendns_access_mode`.
const MODE: Operation = Operation::write(
    &keendns::DESCRIPTOR,
    "proxy_access",
    "web.keendns_access_mode",
);

/// The mode dialog, answering a change that ran with the note of its work beside the outcome.
pub(super) struct Noted(FormDialog);

impl Noted {
    /// The dialog `dialog`, answering a change that ran with the note of its work.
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

/// The workflow error that stopped the change of the entry `name`, shown with the sentence
/// that says what the router holds.
fn access_failure(name: &str, error: AccessError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, name)));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// The label of an access mode.
pub(super) const fn mode_key(mode: AccessMode) -> MessageKey {
    match mode {
        AccessMode::Unrestricted => keys::WEB_SYSTEM_KEENDNS_ACCESS_UNRESTRICTED,
        AccessMode::PasswordProtected => keys::WEB_SYSTEM_KEENDNS_ACCESS_PASSWORD,
        AccessMode::None | _ => keys::WEB_SYSTEM_KEENDNS_ACCESS_NONE,
    }
}

/// The dialog that chooses the mode of the entry `name`, `chosen` selected.
fn mode_dialog(router: &str, name: &ObjectName, locale: Locale, chosen: &str) -> FormDialog {
    let choices = [
        AccessMode::None,
        AccessMode::Unrestricted,
        AccessMode::PasswordProtected,
    ]
    .into_iter()
    .map(|mode| Choice::word(locale, mode.name(), mode_key(mode)))
    .collect();
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_TITLE, None),
        with_query(
            &format!("/ui/r/{router}/system/keendns/entry/mode"),
            &[("name", name.as_str())],
        ),
    )
    .with_input(
        Input::new(
            "mode",
            keys::WEB_SYSTEM_KEENDNS_ENTRY_ACCESS,
            chosen.to_owned(),
        )
        .select(choices)
        .help(keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_HELP),
    )
}

/// `GET /ui/r/{router}/system/keendns/entry/mode?name=`: the dialog.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn mode_form(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = MODE.open(&state, &user, &router).await?;
    Ok(mode_dialog(&router, &name, action.locale(), "").show())
}

/// `POST /ui/r/{router}/system/keendns/entry/mode?name=`: sets the entry's mode; asks
/// first, and an entry the router does not list is refused unsent.
///
/// # Errors
///
/// Answers the dialog with its error (422) for a mode the page does not offer, and what
/// the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn mode(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = MODE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let dialog = mode_dialog(&router, &name, locale, params.text("mode")).refusing_at("mode");
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/keendns/entry/mode")),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    Ok(Submission::new(action, &params, Noted(dialog), resubmit)
        .confirming(Risk::Management)
        .refreshing_after_failure()
        .submit(
            |typed| {
                AccessMode::from_name(typed.text("mode"))
                    .ok_or_else(|| Invalid::at("mode", keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_ERROR))
            },
            async |chosen, domain| {
                let operation = access::plan_access(domain, name.as_str(), chosen).await?;
                let entry = name.clone();
                Ok(Planned::reporting(
                    slice::from_ref(&operation),
                    move |changes, context| {
                        Box::pin(async move {
                            match apply_access(changes, context, entry.as_str(), chosen).await {
                                Ok(result) => Ok(Applied::Cli {
                                    unsaved: result.unsaved,
                                    responses: result.responses,
                                }),
                                Err(error) => Err(access_failure(entry.as_str(), error, locale)),
                            }
                        })
                    },
                ))
            },
            async |domain| viewer.refreshed(domain).await,
        )
        .await)
}
