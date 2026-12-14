//! Applying an IPv6 list to an interface: the dialog, its checks, the plan and the read-back.

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    RouterCtx,
    firewall::{
        descriptor::DESCRIPTOR,
        ipv6::{change, read},
        model::Direction,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    forms::applied,
    views::{Spot, refreshed},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unusable,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        read_failure::{ReadProblem, domain_problem},
        request::{Params, shown_query},
        respond::Answer,
        submit::{Invalid, Submission},
    },
    routing_page::{
        frame::interface_names,
        reply::{Replying, refused, unread},
    },
};

/// A list applied to an interface, audited as `web.firewall_ipv6_bind`.
const BIND: Operation = Operation::write(&DESCRIPTOR, "ipv6_binding", "web.firewall_ipv6_bind");

/// What the Apply IPv6 list dialog needs of the router: its IPv6 lists and its interfaces.
struct Choices {
    /// The lists, by name.
    lists: Vec<String>,
    /// The interfaces, by name.
    interfaces: Vec<String>,
}

/// The lists and interfaces of the router.
///
/// # Errors
///
/// Returns the message saying the router could not be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn choices(domain: &RouterCtx) -> Result<Choices, ReadProblem> {
    let listing = read::listing(domain).await.map_err(|error| {
        tracing::warn!(%error, "IPv6 firewall page: lists unavailable");
        domain_problem(&error)
    })?;
    Ok(Choices {
        lists: listing
            .lists()
            .iter()
            .map(|list| list.name().to_owned())
            .collect(),
        interfaces: interface_names(domain).await?,
    })
}

/// `GET /ui/r/{router}/firewall/ipv6/bind`: the Apply IPv6 list dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = BIND.open(&state, &user, &router).await?;
    let locale = action.locale();
    let found = choices(&action.context().await?)
        .await
        .map_err(|message| unusable(locale, &message))?;
    let mut dialog = form(locale, &router, &Params::default(), &found);
    if found.lists.is_empty() {
        dialog = dialog.with_error("list", tr(locale, keys::WEB_FIREWALL_ERROR_NO_LISTS, None));
    }
    Ok(dialog.show())
}

/// `POST /ui/r/{router}/firewall/ipv6/bind`: applies the list and reads it back.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), 403 for a management change the role may not
/// make, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = BIND.open(&state, &user, &router).await?;
    let locale = action.locale();
    let found = match choices(&action.context().await?).await {
        Ok(found) => found,
        Err(message) => return Ok(refused(action, unread(locale, &message)).await),
    };
    let values = Params::new(Vec::new(), pairs);
    let dialog = Replying::new(form(locale, &router, &values, &found));
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/firewall/ipv6/bind"),
        "#page-outcome",
    );
    Ok(Submission::new(action, &values, dialog, resubmit)
        .submit_reading(
            async |submitted, _domain| {
                let text = |name: &str| submitted.text(name).trim().to_owned();
                let (list, interface) = (text("list"), text("interface"));
                let direction = match text("direction").as_str() {
                    "in" => Direction::In,
                    "out" => Direction::Out,
                    _ => {
                        return Err(Invalid::at("direction", keys::WEB_ROUTING_ERROR_CHOICE).into());
                    }
                };
                if !found.lists.contains(&list) {
                    return Err(Invalid::at("list", keys::WEB_ROUTING_ERROR_CHOICE).into());
                }
                if !found.interfaces.contains(&interface) {
                    return Err(Invalid::at("interface", keys::WEB_ROUTING_ERROR_CHOICE).into());
                }
                Ok((list, interface, direction))
            },
            async |(list, interface, direction), domain| {
                Ok(applied(
                    change::plan_bind(domain, &interface, &list, direction).await?,
                ))
            },
            async |domain| {
                refreshed(
                    domain,
                    (&router, &shown_query(&headers)),
                    (Spot::Bindings, &user),
                    locale,
                )
                .await
            },
        )
        .await)
}

/// The Apply IPv6 list dialog on `router` with `values` and the router's `found` choices.
fn form(locale: Locale, router: &str, values: &Params, found: &Choices) -> FormDialog {
    let value = |name: &str| values.text(name).to_owned();
    let lists = found.lists.iter().map(|name| Choice::plain(name)).collect();
    let interfaces = found
        .interfaces
        .iter()
        .map(|name| Choice::plain(name))
        .collect();
    let directions = vec![
        Choice::word(locale, "in", keys::WEB_FIREWALL_DIRECTION_IN),
        Choice::word(locale, "out", keys::WEB_FIREWALL_DIRECTION_OUT),
    ];
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_FIREWALL_IPV6_BIND_ADD, None),
        format!("/ui/r/{router}/firewall/ipv6/bind"),
    )
    .submit(keys::WEB_FIREWALL_IPV6_BIND_ADD)
    .with_input(Input::new("list", keys::WEB_FIREWALL_FIELD_LIST, value("list")).select(lists))
    .with_input(
        Input::new(
            "interface",
            keys::WEB_ROUTING_FIELD_INTERFACE,
            value("interface"),
        )
        .select(interfaces),
    )
    .with_input(
        Input::new(
            "direction",
            keys::WEB_FIREWALL_FIELD_DIRECTION,
            value("direction"),
        )
        .select(directions)
        .help(keys::WEB_FIREWALL_HELP_DIRECTION),
    )
}
