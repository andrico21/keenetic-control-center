//! Removing an IPv6 rule and taking an IPv6 list off an interface: each asks first, then plans,
//! sends and reads the change back.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::firewall::{
    descriptor::DESCRIPTOR,
    ipv6::{change, model::Rule, read},
    model::Direction,
};
use kcc_i18n::{bundle::tr, keys};
use serde::Deserialize;

use super::{
    forms::applied,
    views::{Spot, direction_text, refreshed},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, missing, shown_query, with_query},
        respond::Answer,
        submit::{Formless, Submission, rejected::Rejected},
    },
    routing_page::reply::{ConfirmDialog, Replying, unread},
};

/// A rule removed, audited as `web.firewall_ipv6_rule_remove`.
const REMOVE_RULE: Operation =
    Operation::write(&DESCRIPTOR, "ipv6_rule", "web.firewall_ipv6_rule_remove");

/// A list taken off an interface, audited as `web.firewall_ipv6_unbind`.
const UNBIND: Operation = Operation::write(&DESCRIPTOR, "ipv6_binding", "web.firewall_ipv6_unbind");

/// The rule a removal names, as the rules table links it.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct RuleQuery {
    /// The list.
    #[serde(default)]
    list: String,
    /// The words of the rule as the router stores them.
    #[serde(default)]
    rule: String,
}

impl RuleQuery {
    /// The rule named, when its words are one the domain models.
    fn rule(&self) -> Option<Rule> {
        let words: Vec<String> = self.rule.split_whitespace().map(str::to_owned).collect();
        Rule::from_words(&words)
    }
}

/// The binding an unbinding names, as the bindings table links it.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct BindingQuery {
    /// The interface.
    #[serde(default)]
    interface: String,
    /// The list.
    #[serde(default)]
    list: String,
    /// `in` or `out`.
    #[serde(default)]
    direction: String,
}

impl BindingQuery {
    /// The direction named.
    fn direction(&self) -> Option<Direction> {
        match self.direction.as_str() {
            "in" => Some(Direction::In),
            "out" => Some(Direction::Out),
            _ => None,
        }
    }
}

/// `GET /ui/r/{router}/firewall/ipv6/rule/remove?list=&rule=`: asks first.
///
/// # Errors
///
/// Answers 404 for a rule the domain cannot express, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn rule_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<RuleQuery>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let _rule = query.rule().ok_or_else(missing)?;
    let action = REMOVE_RULE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set("name", query.list.clone());
    let title = tr(
        locale,
        keys::WEB_FIREWALL_IPV6_RULE_REMOVE_TITLE,
        Some(&args),
    );
    let url = with_query(
        &format!("/ui/r/{router}/firewall/ipv6/rule/remove"),
        &[("list", &query.list), ("rule", &query.rule)],
    );
    Ok(ConfirmDialog::new(locale, title, keys::WEB_FIREWALL_IPV6_RULE_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/firewall/ipv6/rule/remove?list=&rule=`: removes the rule and reads it back.
///
/// # Errors
///
/// Answers 404 for a rule the domain cannot express or the router does not list, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn rule_remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<RuleQuery>,
    headers: HeaderMap,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let rule = query.rule().ok_or_else(missing)?;
    let action = REMOVE_RULE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/firewall/ipv6/rule/remove"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, domain| {
                    let listing = read::listing(domain)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    let listed = listing.list(&query.list).is_some_and(|list| {
                        list.entries()
                            .iter()
                            .any(|entry| Rule::from_words(entry.rule().words()) == Some(rule))
                    });
                    if listed {
                        Ok(())
                    } else {
                        Err(Rejected::Missing)
                    }
                },
                async |(), domain| {
                    Ok(applied(
                        change::plan_remove_rule(domain, &query.list, &rule).await?,
                    ))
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
            .await,
    )
}

/// `GET /ui/r/{router}/firewall/ipv6/unbind?interface=&list=&direction=`: asks first.
///
/// # Errors
///
/// Answers 404 for a malformed binding, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn unbind_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<BindingQuery>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let direction = query.direction().ok_or_else(missing)?;
    let action = UNBIND.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set("name", query.list.clone());
    args.set(
        "value",
        format!("{}, {}", query.interface, direction_text(locale, direction)),
    );
    let title = tr(locale, keys::WEB_FIREWALL_UNBIND_TITLE, Some(&args));
    let url = with_query(
        &format!("/ui/r/{router}/firewall/ipv6/unbind"),
        &[
            ("interface", &query.interface),
            ("list", &query.list),
            ("direction", &query.direction),
        ],
    );
    Ok(ConfirmDialog::new(locale, title, keys::WEB_FIREWALL_UNBIND_TEXT, url).show())
}

/// `POST /ui/r/{router}/firewall/ipv6/unbind?...`: stops applying the list and reads it back.
///
/// # Errors
///
/// Answers 404 for a malformed binding or one the router does not list, and what the kit answers
/// when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn unbind(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<BindingQuery>,
    headers: HeaderMap,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let direction = query.direction().ok_or_else(missing)?;
    let action = UNBIND.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/firewall/ipv6/unbind"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, domain| {
                    let listing = read::listing(domain)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?;
                    let bound = listing.bindings().iter().any(|binding| {
                        binding.interface() == query.interface
                            && binding.list() == query.list
                            && binding.direction() == direction
                    });
                    if bound {
                        Ok(())
                    } else {
                        Err(Rejected::Missing)
                    }
                },
                async |(), domain| {
                    Ok(applied(
                        change::plan_unbind(domain, &query.interface, &query.list, direction)
                            .await?,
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
            .await,
    )
}
