//! Adding an IPv6 rule: the dialog, its checks, the plan and the read-back.

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    ChangeOp,
    firewall::{
        descriptor::DESCRIPTOR,
        ipv6::{
            change,
            model::{Endpoint, Ports, Protocol, Rule},
        },
        model::Action,
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_rci::ObjectName;

use super::views::{Spot, refreshed};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        request::{Params, shown_query},
        respond::Answer,
        submit::{Invalid, Planned, Submission},
        values,
    },
    routing_page::reply::Replying,
};

/// A rule added, audited as `web.firewall_ipv6_rule_add`.
const RULE: Operation = Operation::write(&DESCRIPTOR, "ipv6_rule", "web.firewall_ipv6_rule_add");

/// The protocols a rule offers, by their keyword.
const PROTOCOLS: [Protocol; 8] = [
    Protocol::Tcp,
    Protocol::Udp,
    Protocol::Icmp,
    Protocol::Ipv6,
    Protocol::Esp,
    Protocol::Ahp,
    Protocol::Pcp,
    Protocol::Sctp,
];

/// The change `op`, run and read back by the IPv6 firewall domain.
pub(crate) fn applied(op: ChangeOp) -> Planned {
    let operations = [op.clone()];
    Planned::working(&operations, move |changes, _context| {
        Box::pin(async move {
            change::apply(changes, &op)
                .await
                .map(|result| Applied::Cli {
                    unsaved: result.unsaved,
                    responses: result.responses,
                })
        })
    })
}

/// `GET /ui/r/{router}/firewall/ipv6/rule/new`: the Add IPv6 rule dialog.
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
) -> Result<Response, Answer> {
    let action = RULE.open(&state, &user, &router).await?;
    Ok(rule_form(action.locale(), &router, &Params::default()).show())
}

/// `POST /ui/r/{router}/firewall/ipv6/rule/new`: checks the rule, adds it and reads it back.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), 403 for a management change the role may not
/// make, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn rule_add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = RULE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let values = Params::new(Vec::new(), pairs);
    let dialog = Replying::new(rule_form(locale, &router, &values));
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/firewall/ipv6/rule/new"),
        "#page-outcome",
    );
    Ok(Submission::new(action, &values, dialog, resubmit)
        .submit_reading(
            async |submitted, _domain| {
                let checked = check(submitted).map_err(|(field, rule)| Invalid::at(field, rule))?;
                Ok(checked)
            },
            async |(list, rule), domain| {
                Ok(applied(change::plan_add_rule(domain, &list, &rule).await?))
            },
            async |domain| {
                refreshed(
                    domain,
                    (&router, &shown_query(&headers)),
                    (Spot::Rules, &user),
                    locale,
                )
                .await
            },
        )
        .await)
}

/// The list and rule the Add IPv6 rule dialog describes.
///
/// # Errors
///
/// Returns the field to correct and why.
fn check(values: &Params) -> Result<(String, Rule), (&'static str, MessageKey)> {
    let text = |name: &str| values.text(name).trim().to_owned();
    let list = text("list");
    if list.parse::<ObjectName>().is_err() {
        return Err(("list", keys::WEB_ROUTING_ERROR_NAME));
    }
    let action = match text("action").as_str() {
        "permit" => Action::Permit,
        "deny" => Action::Deny,
        _ => return Err(("action", keys::WEB_ROUTING_ERROR_CHOICE)),
    };
    let protocol =
        Protocol::named(&text("protocol")).ok_or(("protocol", keys::WEB_ROUTING_ERROR_CHOICE))?;
    let source = Endpoint::parse("source", &text("source"))
        .map_err(|_error| ("source", keys::WEB_FIREWALL_IPV6_ERROR_ENDPOINT))?;
    let destination = Endpoint::parse("destination", &text("destination"))
        .map_err(|_error| ("destination", keys::WEB_FIREWALL_IPV6_ERROR_ENDPOINT))?;
    let port = |name: &'static str| values::port(&text(name)).map_err(|key| (name, key));
    let source_ports = match port("source_port")? {
        Some(first) => Ports::new("source-port", first, None)
            .map_err(|_error| ("source_port", keys::WEB_ROUTING_ERROR_PORT))?,
        None => Ports::Any,
    };
    let destination_ports = match (port("destination_port")?, port("end_port")?) {
        (None, None) => Ports::Any,
        (Some(low), high) => Ports::new("destination-port", low, high)
            .map_err(|_error| ("end_port", keys::WEB_NAT_ERROR_RANGE))?,
        (None, Some(_)) => return Err(("destination_port", keys::WEB_NAT_ERROR_NEEDS_PORT)),
    };
    let rule = Rule::new(
        (action, protocol),
        (source, source_ports),
        (destination, destination_ports),
    )
    .map_err(|_error| ("destination_port", keys::WEB_NAT_ERROR_PORTS))?;
    Ok((list, rule))
}

/// The Add IPv6 rule dialog on `router` with `values`.
fn rule_form(locale: Locale, router: &str, values: &Params) -> FormDialog {
    let value = |name: &str| values.text(name).to_owned();
    let actions = vec![
        Choice::word(locale, "permit", keys::WEB_FIREWALL_ACTION_PERMIT),
        Choice::word(locale, "deny", keys::WEB_FIREWALL_ACTION_DENY),
    ];
    let protocols = PROTOCOLS
        .iter()
        .map(|protocol| match protocol {
            Protocol::Tcp => Choice::word(locale, "tcp", keys::WEB_ROUTING_PROTOCOL_TCP),
            Protocol::Udp => Choice::word(locale, "udp", keys::WEB_ROUTING_PROTOCOL_UDP),
            Protocol::Icmp => Choice::word(locale, "icmp", keys::WEB_ROUTING_PROTOCOL_ICMP),
            Protocol::Ipv6 | Protocol::Esp | Protocol::Ahp | Protocol::Pcp | Protocol::Sctp | _ => {
                Choice::plain(protocol.name())
            }
        })
        .collect();
    let endpoint = |name: &'static str, label: MessageKey| {
        let shown = if value(name).is_empty() {
            "any".to_owned()
        } else {
            value(name)
        };
        Input::new(name, label, shown)
            .max_chars(64)
            .help(keys::WEB_FIREWALL_IPV6_HELP_ENDPOINT)
            .rule(keys::WEB_FIREWALL_IPV6_ERROR_ENDPOINT)
    };
    let port = |name: &'static str, label: MessageKey, help: MessageKey| {
        Input::new(name, label, value(name))
            .number(1, i64::from(u16::MAX))
            .optional()
            .help(help)
            .rule(keys::WEB_ROUTING_ERROR_PORT)
    };
    let title = tr(locale, keys::WEB_FIREWALL_IPV6_RULE_ADD, None);
    FormDialog::network(
        locale,
        title,
        format!("/ui/r/{router}/firewall/ipv6/rule/new"),
    )
    .submit(keys::WEB_FIREWALL_IPV6_RULE_ADD)
    .with_input(
        Input::new("list", keys::WEB_FIREWALL_FIELD_LIST, value("list"))
            .max_chars(64)
            .help(keys::WEB_FIREWALL_HELP_LIST)
            .rule(keys::WEB_ROUTING_ERROR_NAME),
    )
    .with_input(
        Input::new("action", keys::WEB_FIREWALL_FIELD_ACTION, value("action")).select(actions),
    )
    .with_input(
        Input::new("protocol", keys::WEB_NAT_FIELD_PROTOCOL, value("protocol")).select(protocols),
    )
    .with_input(endpoint("source", keys::WEB_FIREWALL_FIELD_SOURCE))
    .with_input(port(
        "source_port",
        keys::WEB_FIREWALL_FIELD_SOURCE_PORT,
        keys::WEB_FIREWALL_HELP_PORT,
    ))
    .with_input(endpoint(
        "destination",
        keys::WEB_FIREWALL_FIELD_DESTINATION,
    ))
    .with_input(port(
        "destination_port",
        keys::WEB_FIREWALL_FIELD_DESTINATION_PORT,
        keys::WEB_FIREWALL_HELP_PORT,
    ))
    .with_input(port(
        "end_port",
        keys::WEB_NAT_FIELD_END_PORT,
        keys::WEB_FIREWALL_IPV6_HELP_END_PORT,
    ))
}
