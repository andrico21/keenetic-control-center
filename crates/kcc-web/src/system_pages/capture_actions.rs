//! The actions of the capture and cable pages: the rule dialog and its change, Start, Reset
//! and the cable test.
//!
//! A rule, Start and Reset are destructive (the router writes captures to its storage): the
//! router name is typed first. The cable test is a management change: it explains the
//! fail-safe timer first. Every change runs through the change workflow and is planned by
//! the monitor domain, which lists the interface in its exact spelling first.

use axum::{
    Form,
    extract::{Path, Query, RawQuery, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::monitor::{self, plan};

use super::{
    capture_form,
    shared::{NoDialog, merged},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        request::Params,
        respond::Answer,
        submit::{Planned, Submission},
    },
};

/// Setting a capture rule, audited as `web.capture_rule`.
pub(super) const SET: Operation =
    Operation::write(&monitor::DESCRIPTOR, "rule", "web.capture_rule");

/// Starting a capture, audited as `web.capture_start`.
pub(super) const START: Operation =
    Operation::write(&monitor::DESCRIPTOR, "start", "web.capture_start");

/// Resetting a capture, audited as `web.capture_reset`.
pub(super) const RESET: Operation =
    Operation::write(&monitor::DESCRIPTOR, "reset", "web.capture_reset");

/// Testing a cable, audited as `web.cable_test`.
pub(super) const CABLE: Operation =
    Operation::write(&monitor::DESCRIPTOR, "cable_test", "web.cable_test");

/// `GET /ui/r/{router}/system/capture/rule?name=`: the rule dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn rule_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = SET.open(&state, &user, &router).await?;
    let name = Params::of(query);
    Ok(capture_form::dialog(&router, action.locale(), name.text("name")).show())
}

/// `POST /ui/r/{router}/system/capture/rule`: checks the form, asks for the router name,
/// then plans the rule with the monitor domain and runs it.
///
/// # Errors
///
/// Answers the dialog with its field error (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn rule(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::of(pairs);
    let name = params.object("name")?;
    let action = SET.open(&state, &user, &router).await?;
    let dialog = capture_form::dialog(&router, action.locale(), name.as_str()).values(&params);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/capture/rule")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .confirming(Risk::Destructive)
        .submit(
            capture_form::check,
            async |spec, domain| {
                let operation = plan::plan_set(domain, &name, &spec).await?;
                let request = monitor::change_request(&operation, name.as_str());
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |_domain| None,
        )
        .await)
}

/// Which plan an action of the capture page runs.
#[derive(Clone, Copy)]
enum Act {
    /// Start the capture.
    Start,
    /// Stop and reset the capture.
    Reset,
    /// Test the cable.
    Cable,
}

impl Act {
    /// The route below `/system/` and the risk the confirmation asks for.
    const fn route(self) -> (&'static str, Risk) {
        match self {
            Self::Start => ("capture/start", Risk::Destructive),
            Self::Reset => ("capture/reset", Risk::Destructive),
            Self::Cable => ("cable/test", Risk::Management),
        }
    }

    /// The operation the action opens.
    const fn operation(self) -> Operation {
        match self {
            Self::Start => START,
            Self::Reset => RESET,
            Self::Cable => CABLE,
        }
    }
}

/// Runs `act` on the interface the `name` of the request names.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
async fn run(
    state: &WebState,
    (router, user): (&str, &CurrentUser),
    query: Option<&str>,
    (form, act): (Vec<(String, String)>, Act),
) -> Result<Response, Answer> {
    let params = Params::of(merged(query, form));
    let name = params.object("name")?;
    let action = act.operation().open(state, user, router).await?;
    let (slug, risk) = act.route();
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/{slug}")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, NoDialog, resubmit)
        .confirming(risk)
        .submit(
            |_params| Ok(()),
            async |(), domain| {
                let operation = match act {
                    Act::Start => plan::plan_start(domain, &name).await?,
                    Act::Reset => plan::plan_reset(domain, &name).await?,
                    Act::Cable => plan::plan_cable_test(domain, &name).await?,
                };
                let request = monitor::change_request(&operation, name.as_str());
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |_domain| None,
        )
        .await)
}

/// `POST /ui/r/{router}/system/capture/start?name=`: starts the capture of an interface once
/// the router name was typed.
///
/// # Errors
///
/// As [`run`].
// NOT cancel-safe: see [`run`].
pub(crate) async fn start(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    run(
        &state,
        (&router, &user),
        query.as_deref(),
        (form, Act::Start),
    )
    .await
}

/// `POST /ui/r/{router}/system/capture/reset?name=`: stops the capture of an interface and
/// discards its rule once the router name was typed.
///
/// # Errors
///
/// As [`run`].
// NOT cancel-safe: see [`run`].
pub(crate) async fn reset(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    run(
        &state,
        (&router, &user),
        query.as_deref(),
        (form, Act::Reset),
    )
    .await
}

/// `POST /ui/r/{router}/system/cable/test?name=`: tests the cable of an Ethernet port as
/// a management change.
///
/// # Errors
///
/// As [`run`].
// NOT cancel-safe: see [`run`].
pub(crate) async fn cable(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    run(
        &state,
        (&router, &user),
        query.as_deref(),
        (form, Act::Cable),
    )
    .await
}
