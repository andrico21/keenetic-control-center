//! Add a Wi-Fi network on the Wi-Fi page.
//!
//! The dialog takes its id, name, password, security and the segment it is bound to. The
//! Wi-Fi domain builds the network, verifies it and enables it, and removes it again when
//! that fails.
//!
//! The password is typed twice in write-only fields: it never shows a value, travels only in
//! the form body into a `SecretString` and reaches the router through the Wi-Fi domain's plan.

use core::slice;

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError, RouterCtx, interfaces,
    wifi::{self, network_add::NetworkAddError},
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    clients_pages::answer,
    markup::Rendered,
    net_change::{unread, unread_change},
    net_pages::{Call, Tab},
    net_wifi,
    net_wifi_network_draft::Draft,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::FormDialog,
        outcome::{Failure, Outcome},
        read_failure::domain_problem,
        request::Params,
        respond::Answer,
        submit::{
            self, Invalid, Planned, Submission,
            rejected::Rejected,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::{Entry, REPEAT, SECRET, entry},
};

/// Adding a network, audited as `web.wifi_network_add`.
const ADD: Operation = Operation::write(&wifi::DESCRIPTOR, "network_add", "web.wifi_network_add");

/// The bridges of the router of `domain`: the segments a network may be bound to.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn bridges(domain: &RouterCtx) -> Result<Vec<String>, DomainError> {
    Ok(interfaces::read_interfaces(domain)
        .await?
        .into_iter()
        .filter(|(_, interface)| interface.kind.as_deref() == Some("Bridge"))
        .map(|(name, _)| name)
        .collect())
}

/// An Add dialog, answering a change that ran with the note of its work beside the outcome, as
/// the pages that report one do.
pub(crate) struct Noted(FormDialog);

impl Noted {
    /// The answer of `dialog`, noting what its change left.
    pub(crate) const fn new(dialog: FormDialog) -> Self {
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

/// The workflow error that stopped the addition of the network `id`, shown with the sentence
/// that says what the router holds.
fn add_failure(id: &ObjectName, error: NetworkAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, id.as_str())));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `GET /ui/r/{router}/wifi/network-add`: the Add network dialog.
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
    let segments = bridges(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    Ok(Draft::opening()
        .form(&router, action.locale(), &segments)
        .show())
}

/// `POST /ui/r/{router}/wifi/network-add`: checks the new network, plans it with the Wi-Fi
/// domain and adds it: built and verified first, enabled second, removed again on failure.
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
    let password = match entry(&mut form) {
        Entry::New(secret) => Ok(secret),
        Entry::Mismatch => Err(Invalid::at(REPEAT, keys::WEB_SECRET_MISMATCH)),
        Entry::Keep => Err(Invalid::at(SECRET, keys::WEB_WIFI_NETWORK_PSK_RULE)),
    };
    let params = Params::new(Vec::new(), form);
    let draft = Draft::from_params(&params);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let segments = match bridges(&reading).await {
        Ok(found) => found,
        Err(error) => return Err(unread_change(action, &error).await),
    };
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(format!("/ui/r/{router}/wifi/network-add"), "#page-outcome");
    Ok(Submission::new(
        action,
        &params,
        Noted::new(draft.form(&router, locale, &segments)),
        resubmit,
    )
    .refreshing_after_failure()
    .submit_reading(
        async |_params, domain| {
            let listed = match wifi::networks::read(domain).await {
                Ok(found) => found,
                Err(error) => {
                    return Err(Rejected::Failed(
                        domain_problem(&error).failure(locale, "unreachable"),
                    ));
                }
            };
            draft
                .check(password, (&listed, &segments))
                .map_err(|problems| Rejected::Invalid(Invalid::from(problems)))
        },
        async |spec, domain| {
            let operation = wifi::network_plan::plan_network_add(domain, &spec).await?;
            Ok(Planned::reporting(
                slice::from_ref(&operation),
                move |changes, context| {
                    Box::pin(async move {
                        match wifi::network_plan::apply_network_add(changes, context, &spec).await {
                            Ok(result) => Ok(Applied::Cli {
                                unsaved: result.unsaved,
                                responses: result.responses,
                            }),
                            Err(error) => Err(add_failure(&spec.id, error, locale)),
                        }
                    })
                },
            ))
        },
        async |domain| net_wifi::refreshed(call, domain).await,
    )
    .await)
}
