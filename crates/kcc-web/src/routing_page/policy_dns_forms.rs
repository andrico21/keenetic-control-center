//! The routes by domain list of the connection policies.
//!
//! The Add DNS route dialog and the removal of one route. The policies domain plans each change
//! from what the router lists and reads it back from `show rc`.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, RouterCtx, dns,
    policies::{
        descriptor::DESCRIPTOR,
        dns_route::{apply::apply, model::PolicyDnsRoute, plan::plan},
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use serde::Deserialize;

use super::{
    frame::interface_names,
    policy_change::{NameQuery, find, known, refreshed, submission},
    reply::{refused, unread},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unusable,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        read_failure::{ReadProblem, domain_problem},
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Formless, Invalid, Planned},
    },
};

/// A route by domain list added, audited as `web.routing_policy_dns_route`.
const ADD: Operation = Operation::write(&DESCRIPTOR, "dns_route", "web.routing_policy_dns_route");

/// A route by domain list removed, audited as `web.routing_policy_dns_route_remove`.
const REMOVE: Operation = Operation::write(
    &DESCRIPTOR,
    "dns_route",
    "web.routing_policy_dns_route_remove",
);

/// The route a Remove action names.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct RouteQuery {
    /// The policy's name.
    #[serde(default)]
    name: String,
    /// The domain list.
    #[serde(default)]
    group: String,
    /// The next hop, when the route names one.
    #[serde(default)]
    gateway: Option<String>,
    /// The egress interface, when the route names one.
    #[serde(default)]
    interface: Option<String>,
}

/// The domain lists the router keeps, and the interfaces it lists.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn choices(domain: &RouterCtx) -> Result<(Vec<String>, Vec<String>), ReadProblem> {
    let configuration = dns::read_configuration(domain)
        .await
        .map_err(|error| domain_problem(&error))?;
    let groups = dns::configured::lists(domain.client.log_id(), &configuration)
        .map_err(|error| domain_problem(&error))?
        .into_iter()
        .map(|list| list.name)
        .collect();
    Ok((groups, interface_names(domain).await?))
}

/// The Add DNS route dialog of the policy `name` on `router` with `values`.
fn form(
    locale: Locale,
    (router, name): (&str, &str),
    values: &Params,
    (groups, interfaces): &(Vec<String>, Vec<String>),
) -> FormDialog {
    let mut args = FluentArgs::new();
    args.set("name", name.to_owned());
    let title = tr(
        locale,
        keys::WEB_ROUTING_POLICY_DNS_ROUTE_TITLE,
        Some(&args),
    );
    let post_to = with_query(
        &format!("/ui/r/{router}/routing/policy/dns-route"),
        &[("name", name)],
    );
    let listed = |names: &[String]| names.iter().map(|found| Choice::plain(found)).collect();
    FormDialog::network(locale, title, post_to)
        .submit(keys::WEB_ROUTING_POLICY_DNS_ROUTE)
        .with_input(
            Input::new(
                "group",
                keys::WEB_ROUTING_FIELD_GROUP,
                values.text("group").to_owned(),
            )
            .select(listed(groups))
            .help(keys::WEB_ROUTING_POLICY_DNS_ROUTE_TEXT),
        )
        .with_input(
            Input::new(
                "interface",
                keys::WEB_ROUTING_FIELD_INTERFACE,
                values.text("interface").to_owned(),
            )
            .select(listed(interfaces))
            .optional(),
        )
        .with_input(
            Input::new(
                "gateway",
                keys::WEB_ROUTING_FIELD_GATEWAY,
                values.text("gateway").to_owned(),
            )
            .optional()
            .rule(keys::WEB_ROUTING_ERROR_TARGET),
        )
        .with_input(Input::check(
            "auto",
            keys::WEB_ROUTING_FIELD_AUTO,
            values.get("auto").is_some(),
        ))
        .with_input(Input::check(
            "reject",
            keys::WEB_ROUTING_FIELD_REJECT,
            values.get("reject").is_some(),
        ))
}

/// `op`, applied through the policies domain's read-back.
fn applied(op: ChangeOp) -> Planned {
    let planned = [op.clone()];
    Planned::working(&planned, move |changes, context| {
        Box::pin(async move {
            let result = apply(changes, context, &op)
                .await
                .map_err(WorkflowError::from)?;
            Ok(Applied::Cli {
                unsaved: result.unsaved,
                responses: result.responses,
            })
        })
    })
}

/// `GET /ui/r/{router}/routing/policy/dns-route?name=`: the Add DNS route dialog.
///
/// # Errors
///
/// Answers 404 for a policy the router does not have, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<NameQuery>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let policy = find(&domain, query.name())
        .await
        .map_err(|message| unusable(action.locale(), &message))?
        .ok_or_else(missing)?;
    let found = choices(&domain)
        .await
        .map_err(|message| unusable(action.locale(), &message))?;
    Ok(form(
        action.locale(),
        (&router, policy.name()),
        &Params::default(),
        &found,
    )
    .show())
}

/// `POST /ui/r/{router}/routing/policy/dns-route?name=`: adds the route and reads it back.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), 404 for a policy the router does not
/// have, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<NameQuery>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let found = match choices(&action.context().await?).await {
        Ok(listed) => listed,
        Err(message) => return Ok(refused(action, unread(locale, &message)).await),
    };
    let values = Params::new(Vec::new(), pairs);
    let dialog = form(locale, (&router, query.name()), &values, &found);
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/routing/policy/dns-route"),
            &[("name", query.name())],
        ),
        "#page-outcome",
    );
    Ok(submission(action, (&values, resubmit), dialog)
        .submit_reading(
            async |submitted, domain| {
                let policy = known(domain, query.name(), locale).await?;
                let group = submitted.text("group").trim();
                if !found.0.iter().any(|name| name == group) {
                    return Err(Invalid::at("group", keys::WEB_ROUTING_ERROR_CHOICE).into());
                }
                let interface = submitted.text("interface").trim();
                if !interface.is_empty() && !found.1.iter().any(|name| name == interface) {
                    return Err(Invalid::at("interface", keys::WEB_ROUTING_ERROR_CHOICE).into());
                }
                let gateway = submitted.text("gateway").trim();
                if interface.is_empty() && gateway.is_empty() {
                    return Err(Invalid::at("gateway", keys::WEB_ROUTING_ERROR_TARGET).into());
                }
                let route = PolicyDnsRoute::new(
                    group,
                    (!gateway.is_empty()).then(|| gateway.to_owned()),
                    (!interface.is_empty()).then(|| interface.to_owned()),
                    (
                        submitted.get("auto").is_some(),
                        submitted.get("reject").is_some(),
                    ),
                );
                Ok((policy, route))
            },
            async |(policy, route), domain| {
                Ok(applied(plan(domain, policy.name(), &route, true).await?))
            },
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}

/// `POST /ui/r/{router}/routing/policy/dns-route-remove?name=&group=&gateway=&interface=`:
/// removes the route and checks that no neighbour went with it.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<RouteQuery>,
    headers: HeaderMap,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let mut pairs = vec![
        ("name", query.name.as_str()),
        ("group", query.group.as_str()),
    ];
    for (member, value) in [("gateway", &query.gateway), ("interface", &query.interface)] {
        if let Some(word) = value {
            pairs.push((member, word.as_str()));
        }
    }
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/routing/policy/dns-route-remove"),
            &pairs,
        ),
        "#page-outcome",
    );
    Ok(submission(action, (&params, resubmit), Formless)
        .submit_reading(
            async |_params, domain| Ok(known(domain, &query.name, locale).await?),
            async |policy, domain| {
                let route = PolicyDnsRoute::new(
                    &query.group,
                    query.gateway.clone(),
                    query.interface.clone(),
                    (false, false),
                );
                Ok(applied(plan(domain, policy.name(), &route, false).await?))
            },
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}
