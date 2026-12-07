//! The handlers of a client's speed limit, keyed by its MAC address.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::{clients, traffic_shape};
use kcc_i18n::{bundle::tr, keys};
use kcc_rci::Mac;

use super::{SpeedRegion, address, applied, checked_shape, dialog, prefill};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unread as net_unread,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Formless, Invalid, Submission, rejected::Rejected},
    },
    routing_page::reply::{ConfirmDialog, Replying, unread},
};

/// A client's limit, audited as `web.clients_speed_limit`.
const CLIENT: Operation = Operation::write(
    &clients::DESCRIPTOR,
    "speed_limit",
    "web.clients_speed_limit",
);

/// The removal of a client's limit, audited as `web.clients_speed_limit_remove`.
const CLIENT_REMOVE: Operation = Operation::write(
    &clients::DESCRIPTOR,
    "speed_limit",
    "web.clients_speed_limit_remove",
);

/// `GET /ui/r/{router}/clients/speed[?mac=]`: the dialog of a client's limit, with the limit
/// it has now.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn open(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let mac = address(&params);
    let action = CLIENT.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let shapes = traffic_shape::read_shapes(&domain)
        .await
        .map_err(|error| net_unread(action.locale(), &error))?;
    let current = shapes.hosts.iter().find(|row| {
        row.mac
            .as_deref()
            .is_some_and(|found| found.eq_ignore_ascii_case(&mac))
    });
    let values = prefill(current.map(|row| &row.limit));
    let post_to = format!("/ui/r/{router}/clients/speed");
    Ok(dialog(
        action.locale(),
        post_to,
        keys::WEB_CLIENTS_SPEED_EDIT_TITLE,
        &values,
        Some(&mac),
    )
    .show())
}

/// `POST /ui/r/{router}/clients/speed`: checks the limit, plans it by MAC address and runs it.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::of(form);
    let action = CLIENT.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mac = address(&params);
    let form_dialog = dialog(
        locale,
        format!("/ui/r/{router}/clients/speed"),
        keys::WEB_CLIENTS_SPEED_EDIT_TITLE,
        &params,
        Some(&mac),
    );
    let resubmit = Resubmit::new(format!("/ui/r/{router}/clients/speed"), "#page-outcome");
    Ok(Submission::new(action, &params, form_dialog, resubmit)
        .submit(
            |typed| {
                let parsed: Option<Mac> = address(typed).parse().ok();
                let mut findings = Vec::new();
                if parsed.is_none() {
                    findings.push(("mac", keys::WEB_CLIENTS_SPEED_MAC_ERROR));
                }
                match (parsed, checked_shape(typed, true)) {
                    (Some(found), Ok(shape)) => Ok((found, shape)),
                    (_, shape) => {
                        findings.extend(shape.err().into_iter().flat_map(Invalid::into_findings));
                        Err(Invalid::from(findings))
                    }
                }
            },
            async |(client, shape), domain| {
                Ok(applied(
                    traffic_shape::plan_client(domain, client, &shape).await?,
                ))
            },
            async |domain| SpeedRegion::read_back(domain, &router, locale).await,
        )
        .await)
}

/// `GET /ui/r/{router}/clients/speed-remove?mac=`: asks first, naming the client.
///
/// # Errors
///
/// Answers 404 for a request without an address, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let mac = address(&Params::new(query, Vec::new()));
    if mac.parse::<Mac>().is_err() {
        return Err(missing());
    }
    let action = CLIENT_REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set("name", mac.clone());
    let title = tr(locale, keys::WEB_CLIENTS_SPEED_REMOVE_TITLE, Some(&args));
    let url = with_query(
        &format!("/ui/r/{router}/clients/speed-remove"),
        &[("mac", mac.as_str())],
    );
    Ok(ConfirmDialog::new(locale, title, keys::WEB_OPTIONS_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/clients/speed-remove?mac=`: removes the limit of that client and no
/// other, and reads the limits back.
///
/// # Errors
///
/// Answers 404 for an address the router lists no limit for, and what the kit answers when
/// the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let mac_text = address(&params);
    let mac: Mac = mac_text.parse().map_err(|_error| missing())?;
    let action = CLIENT_REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/clients/speed-remove"),
            &[("mac", mac_text.as_str())],
        ),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, domain| {
                    let shapes = traffic_shape::read_shapes(domain)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    shapes
                        .hosts
                        .iter()
                        .any(|row| {
                            row.mac
                                .as_deref()
                                .is_some_and(|found| found.eq_ignore_ascii_case(&mac_text))
                        })
                        .then_some(())
                        .ok_or(Rejected::Missing)
                },
                async |(), domain| {
                    Ok(applied(
                        traffic_shape::plan_remove_client(domain, mac).await?,
                    ))
                },
                async |domain| SpeedRegion::read_back(domain, &router, locale).await,
            )
            .await,
    )
}
