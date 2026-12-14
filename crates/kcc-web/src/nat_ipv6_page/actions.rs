//! Adding and removing an IPv6 pinhole: the dialog, its checks, the plan and the read-back.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    ChangeOp,
    nat::{
        descriptor::DESCRIPTOR,
        pinhole::{
            change,
            model::{Pinhole, Protocol},
            read,
        },
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use serde::Deserialize;

use super::views::{pairs, pinholes_region};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unusable,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        read_failure::domain_problem,
        request::{Params, missing, shown_query, with_query},
        respond::Answer,
        submit::{Formless, Invalid, Planned, Submission, rejected::Rejected},
        values,
    },
    routing_page::{
        frame::interface_names,
        reply::{ConfirmDialog, Replying, refused, unread},
    },
};

/// A pinhole added, audited as `web.nat_ipv6_pinhole_add`.
const ADD: Operation = Operation::write(&DESCRIPTOR, "ipv6_pinhole", "web.nat_ipv6_pinhole_add");

/// A pinhole removed, audited as `web.nat_ipv6_pinhole_remove`.
const REMOVE: Operation =
    Operation::write(&DESCRIPTOR, "ipv6_pinhole", "web.nat_ipv6_pinhole_remove");

/// The protocols a pinhole offers.
const PROTOCOLS: [Protocol; 4] = [
    Protocol::Tcp,
    Protocol::Udp,
    Protocol::TcpUdp,
    Protocol::Icmp6,
];

/// The pinhole a removal names, as the table links it.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct PinholeQuery {
    /// The host's MAC address.
    #[serde(default)]
    mac: String,
    /// The protocol keyword.
    #[serde(default)]
    protocol: Option<String>,
    /// The interface.
    #[serde(default)]
    interface: Option<String>,
    /// The first port.
    #[serde(default)]
    port: Option<u16>,
    /// The last port of a range.
    #[serde(default)]
    end: Option<u16>,
}

impl PinholeQuery {
    /// The pinhole named, when its parts fit together.
    fn pinhole(&self) -> Option<Pinhole> {
        let mut found = Pinhole::new(&self.mac).ok()?;
        if let Some(interface) = &self.interface {
            found = found.on_interface(interface);
        }
        if let Some(word) = &self.protocol {
            found = found.with_protocol(Protocol::named(word)?);
        }
        match self.port {
            Some(first) => found.with_ports(first, self.end).ok(),
            None => self.end.is_none().then_some(found),
        }
    }
}

/// The change `op`, run and read back by the pinhole domain.
fn applied(op: ChangeOp) -> Planned {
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

/// `GET /ui/r/{router}/nat/ipv6/new`: the Open a pinhole dialog.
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
    let names = interface_names(&domain)
        .await
        .map_err(|message| unusable(action.locale(), &message))?;
    Ok(form(action.locale(), &router, &Params::default(), &names).show())
}

/// `POST /ui/r/{router}/nat/ipv6/new`: checks the pinhole, adds it and reads it back.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs_sent): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let names = match interface_names(&action.context().await?).await {
        Ok(found) => found,
        Err(message) => return Ok(refused(action, unread(locale, &message)).await),
    };
    let values = Params::new(Vec::new(), pairs_sent);
    let dialog = Replying::new(form(locale, &router, &values, &names));
    let resubmit = Resubmit::new(format!("/ui/r/{router}/nat/ipv6/new"), "#page-outcome");
    Ok(Submission::new(action, &values, dialog, resubmit)
        .submit_reading(
            async |submitted, _domain| {
                let checked =
                    check(submitted, &names).map_err(|(field, rule)| Invalid::at(field, rule))?;
                Ok(checked)
            },
            async |pinhole, domain| Ok(applied(change::plan_add(domain, &pinhole).await?)),
            async |domain| {
                pinholes_region(
                    domain,
                    (&router, &shown_query(&headers)),
                    (true, locale),
                    true,
                )
                .await
                .ok()
                .flatten()
            },
        )
        .await)
}

/// The pinhole the dialog describes.
///
/// # Errors
///
/// Returns the field to correct and why.
fn check(values: &Params, names: &[String]) -> Result<Pinhole, (&'static str, MessageKey)> {
    let text = |name: &str| values.text(name).trim().to_owned();
    let mut found =
        Pinhole::new(&text("mac")).map_err(|_error| ("mac", keys::WEB_NAT_IPV6_ERROR_MAC))?;
    let interface = text("interface");
    if !interface.is_empty() {
        if !names.contains(&interface) {
            return Err(("interface", keys::WEB_ROUTING_ERROR_CHOICE));
        }
        found = found.on_interface(&interface);
    }
    let word = text("protocol");
    if !word.is_empty() {
        let protocol =
            Protocol::named(&word).ok_or(("protocol", keys::WEB_ROUTING_ERROR_CHOICE))?;
        found = found.with_protocol(protocol);
    }
    let port = |name: &'static str| values::port(&text(name)).map_err(|key| (name, key));
    match (port("port")?, port("end_port")?) {
        (None, None) => Ok(found),
        (Some(first), last) => found.with_ports(first, last).map_err(|_error| {
            if last.is_some() {
                ("end_port", keys::WEB_NAT_ERROR_RANGE)
            } else {
                ("port", keys::WEB_NAT_ERROR_PORTS)
            }
        }),
        (None, Some(_)) => Err(("port", keys::WEB_NAT_ERROR_NEEDS_PORT)),
    }
}

/// The Open a pinhole dialog on `router` with `values` and the router's interface `names`.
fn form(locale: Locale, router: &str, values: &Params, names: &[String]) -> FormDialog {
    let value = |name: &str| values.text(name).to_owned();
    let mut protocols = vec![Choice::word(locale, "", keys::WEB_NAT_ANY)];
    protocols.extend(
        PROTOCOLS
            .iter()
            .map(|protocol| Choice::plain(protocol.name())),
    );
    let mut interfaces = vec![Choice::word(locale, "", keys::WEB_NAT_ANY)];
    interfaces.extend(names.iter().map(|name| Choice::plain(name)));
    let port = |name: &'static str, label: MessageKey, help: MessageKey| {
        Input::new(name, label, value(name))
            .number(1, i64::from(u16::MAX))
            .optional()
            .help(help)
            .rule(keys::WEB_ROUTING_ERROR_PORT)
    };
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_NAT_IPV6_ADD, None),
        format!("/ui/r/{router}/nat/ipv6/new"),
    )
    .submit(keys::WEB_NAT_IPV6_ADD)
    .with_input(
        Input::new("mac", keys::WEB_NAT_IPV6_FIELD_MAC, value("mac"))
            .max_chars(17)
            .help(keys::WEB_NAT_IPV6_HELP_MAC)
            .rule(keys::WEB_NAT_IPV6_ERROR_MAC),
    )
    .with_input(
        Input::new("protocol", keys::WEB_NAT_FIELD_PROTOCOL, value("protocol")).select(protocols),
    )
    .with_input(
        Input::new(
            "interface",
            keys::WEB_ROUTING_FIELD_INTERFACE,
            value("interface"),
        )
        .select(interfaces)
        .help(keys::WEB_NAT_IPV6_HELP_INTERFACE),
    )
    .with_input(port(
        "port",
        keys::WEB_NAT_FIELD_PORT,
        keys::WEB_NAT_HELP_PORT,
    ))
    .with_input(port(
        "end_port",
        keys::WEB_NAT_FIELD_END_PORT,
        keys::WEB_NAT_IPV6_HELP_END_PORT,
    ))
}

/// `GET /ui/r/{router}/nat/ipv6/remove?...`: asks first.
///
/// # Errors
///
/// Answers 404 for a pinhole the domain cannot express, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<PinholeQuery>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let pinhole = query.pinhole().ok_or_else(missing)?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let title = tr(locale, keys::WEB_NAT_IPV6_REMOVE_TITLE, None);
    let named = pairs(&pinhole);
    let borrowed: Vec<(&str, &str)> = named
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let url = with_query(&format!("/ui/r/{router}/nat/ipv6/remove"), &borrowed);
    Ok(ConfirmDialog::new(locale, title, keys::WEB_NAT_IPV6_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/nat/ipv6/remove?...`: removes the pinhole and reads it back.
///
/// # Errors
///
/// Answers 404 for a pinhole the domain cannot express or the router does not list, and what the
/// kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<PinholeQuery>,
    headers: HeaderMap,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let pinhole = query.pinhole().ok_or_else(missing)?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let resubmit = Resubmit::new(format!("/ui/r/{router}/nat/ipv6/remove"), "#page-outcome");
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, domain| {
                    let rows = read::rows(domain)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    if rows
                        .iter()
                        .any(|row| row.pinhole.as_ref() == Some(&pinhole))
                    {
                        Ok(())
                    } else {
                        Err(Rejected::Missing)
                    }
                },
                async |(), domain| Ok(applied(change::plan_remove(domain, &pinhole).await?)),
                async |domain| {
                    pinholes_region(
                        domain,
                        (&router, &shown_query(&headers)),
                        (true, locale),
                        true,
                    )
                    .await
                    .ok()
                    .flatten()
                },
            )
            .await,
    )
}
