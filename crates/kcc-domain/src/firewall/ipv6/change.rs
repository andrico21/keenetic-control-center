//! Catalog-validated IPv6 access-list changes.
//!
//! A rule is added to, or removed from, one list by its whole identity; a list is created by
//! its first rule and applied to an interface by a second, separate change, so a rule never
//! takes effect on traffic before somebody binds its list. Every planner reads the running
//! configuration first and refuses, before anything is sent, a list or an interface that is
//! not listed with exactly the spelling given, a rule that is listed already (an addition),
//! and a rule or binding that is not listed or that another listed rule extends (a removal).

use alloc::vec;
use core::{result::Result as CoreResult, slice};

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use super::{
    line::command,
    model::{Endpoint, Ports, Rule},
    read::Listing,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    firewall::{
        lists::{AccessList, ListEntry},
        management::interfaces_risk,
        model::Direction,
    },
    interfaces::listed,
    ntce::line::labelled,
    system::setting::{Lines, running_lines},
};

/// Plans adding `rule` to the list `list`; the list is created when no list has that name in
/// any spelling.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a list name that is not one safe word,
/// [`DomainError::ItemExists`] when the rule is listed in the list already or another list
/// has the name in another case, [`DomainError::ItemAmbiguous`] when a listed rule of the list
/// begins with the rule's words (the read-back could not tell the addition from that rule),
/// [`DomainError::Validation`] when the catalog refuses the
/// line (the router lacks IPv6 access lists), and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download.
#[inline]
pub async fn plan_add_rule(router: &RouterCtx, list: &str, rule: &Rule) -> Result<ChangeOp> {
    let name = cli_token::object_name(list)?;
    let lines = running_lines(router).await?;
    let listing = Listing::from_lines(&lines);
    let risk = match listing.list(name.as_str()) {
        Some(existing) if stored(existing, rule).next().is_some() => {
            return Err(DomainError::ItemExists);
        }
        Some(existing) if extended(existing, rule) => return Err(DomainError::ItemAmbiguous),
        Some(existing) => bound_risk(router, &listing, existing).await,
        None if case_variant(&listing, name.as_str()) => return Err(DomainError::ItemExists),
        None => Risk::Write,
    };
    rule_command(router, &lines, (name.as_str(), rule, false), risk)
}

/// Plans removing `rule` from the list `list`, which must list it exactly once and no other
/// rule that extends it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the list (spelled exactly) or the rule is not
/// listed, [`DomainError::ItemAmbiguous`] when the router lists the rule twice or another
/// rule begins with its words, and as [`plan_add_rule`] otherwise.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download.
#[inline]
pub async fn plan_remove_rule(router: &RouterCtx, list: &str, rule: &Rule) -> Result<ChangeOp> {
    let lines = running_lines(router).await?;
    let listing = Listing::from_lines(&lines);
    let existing = listing.list(list).ok_or(DomainError::ItemAbsent)?;
    let words = rule.words();
    if stored(existing, rule).next().is_none() {
        return Err(DomainError::ItemAbsent);
    }
    let starting = existing
        .entries()
        .iter()
        .filter(|entry| entry.rule().words().starts_with(&words))
        .count();
    if starting > 1 {
        return Err(DomainError::ItemAmbiguous);
    }
    let risk = bound_risk(router, &listing, existing).await;
    rule_command(router, &lines, (existing.name(), rule, true), risk)
}

/// Plans applying the list `list` to the traffic of `interface` in `direction`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no interface (a row's own id, or its
/// key) or no list with exactly those names, [`DomainError::ItemExists`] when the interface carries a list in that
/// direction already, and as [`plan_add_rule`] otherwise.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_bind(
    router: &RouterCtx,
    interface: &str,
    list: &str,
    direction: Direction,
) -> Result<ChangeOp> {
    let lines = running_lines(router).await?;
    let listing = Listing::from_lines(&lines);
    let existing = listing.list(list).ok_or(DomainError::ItemAbsent)?;
    let id = listed::read(router).await?.row(interface)?.id.to_string();
    if listing
        .bindings()
        .iter()
        .any(|binding| binding.interface() == id && binding.direction() == direction)
    {
        return Err(DomainError::ItemExists);
    }
    let risk = interfaces_risk(router, slice::from_ref(&id)).await;
    binding_command(
        router,
        &lines,
        (&id, existing.name(), direction, false),
        risk,
    )
}

/// Plans taking the list `list` off the traffic of `interface` in `direction`, which the
/// router must list as bound exactly so.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no listed binding has those names and that
/// direction, and as [`plan_add_rule`] otherwise.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_unbind(
    router: &RouterCtx,
    interface: &str,
    list: &str,
    direction: Direction,
) -> Result<ChangeOp> {
    let id = listed::read(router).await?.row(interface)?.id.to_string();
    let lines = running_lines(router).await?;
    let listing = Listing::from_lines(&lines);
    let binding = listing
        .bindings()
        .iter()
        .find(|binding| {
            binding.interface() == id && binding.list() == list && binding.direction() == direction
        })
        .ok_or(DomainError::ItemAbsent)?;
    let risk = interfaces_risk(router, &[binding.interface().to_owned()]).await;
    binding_command(
        router,
        &lines,
        (binding.interface(), binding.list(), direction, true),
        risk,
    )
}

/// The protected request of an IPv6 firewall plan: each line read back, with the rows beside
/// it.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its own.
#[inline]
pub fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    labelled(operation, "ipv6_firewall")
}

/// Executes an IPv6 firewall plan through the protected workflow, which reads each line back
/// from the running configuration before it audits the change.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit (a
/// [`WorkflowError`]).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed and the
// read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    operation: &ChangeOp,
) -> CoreResult<CliChangeResult, WorkflowError> {
    changes.apply_cli(request(operation)?).await
}

/// The entries of `list` that are `rule` exactly.
fn stored<'list>(
    list: &'list AccessList,
    rule: &'list Rule,
) -> impl Iterator<Item = &'list ListEntry> {
    list.entries()
        .iter()
        .filter(move |entry| Rule::from_words(entry.rule().words()).as_ref() == Some(rule))
}

/// Whether a rule of `list` begins with the words of `rule`.
fn extended(list: &AccessList, rule: &Rule) -> bool {
    let words = rule.words();
    list.entries()
        .iter()
        .any(|entry| entry.rule().words().starts_with(&words))
}

/// Whether a list has `name` in another case.
fn case_variant(listing: &Listing, name: &str) -> bool {
    listing
        .lists()
        .iter()
        .any(|list| list.name().eq_ignore_ascii_case(name))
}

/// The risk of changing `list`: management when it is applied to an interface kcc may reach the
/// router through.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, topology reads only.
async fn bound_risk(router: &RouterCtx, listing: &Listing, list: &AccessList) -> Risk {
    let names: Vec<String> = listing
        .bindings()
        .iter()
        .filter(|binding| binding.list() == list.name())
        .map(|binding| binding.interface().to_owned())
        .collect();
    interfaces_risk(router, &names).await
}

/// The plan of adding or removing `rule` in the list `name`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line and
/// [`DomainError::Workflow`] when it does not render the request.
fn rule_command(
    router: &RouterCtx,
    lines: &Lines,
    (name, rule, removal): (&str, &Rule, bool),
    risk: Risk,
) -> Result<ChangeOp> {
    let mut body = json!({});
    insert_side(&mut body, "source", rule.source, rule.source_ports);
    insert_side(
        &mut body,
        "destination",
        rule.destination,
        rule.destination_ports,
    );
    if removal {
        insert(&mut body, "no", json!(true));
    }
    let mut words = vec!["ipv6".to_owned(), "access-list".to_owned(), name.to_owned()];
    words.extend(rule.words());
    command(
        router,
        (&format!("ipv6 access-list {}", rule.action.name()), &body),
        &words,
        (lines, &["ipv6", "access-list", name], risk),
    )
}

/// The plan of binding or unbinding the list `list` on `interface`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one safe word, and as
/// [`rule_command`] otherwise.
fn binding_command(
    router: &RouterCtx,
    lines: &Lines,
    (interface, list, direction, removal): (&str, &str, Direction, bool),
    risk: Risk,
) -> Result<ChangeOp> {
    let mut body = json!({"acl": cli_token::token(list)?, "direction": direction.name()});
    if removal {
        insert(&mut body, "no", json!(true));
    }
    let words = vec![
        "interface".to_owned(),
        cli_token::token(interface)?.to_owned(),
        "ipv6".to_owned(),
        "access-group".to_owned(),
        list.to_owned(),
        direction.name().to_owned(),
    ];
    command(
        router,
        ("interface ipv6 access-group", &body),
        &words,
        (
            lines,
            &["interface", interface, "ipv6", "access-group"],
            risk,
        ),
    )
}

/// Inserts the request members of one rule side: its address (unless any) and its ports.
fn insert_side(body: &mut Value, side: &str, endpoint: Endpoint, ports: Ports) {
    match endpoint {
        Endpoint::Any => {}
        Endpoint::Host(address) => insert(body, side, json!(address.to_string())),
        Endpoint::Prefix(address, length) => {
            insert(body, side, json!(format!("{address}/{length}")));
        }
    }
    match ports {
        Ports::Any => {}
        Ports::One(port) => insert(body, &format!("{side}-port"), json!(port)),
        Ports::Range(first, last) => {
            insert(body, &format!("{side}-port"), json!(first));
            insert(body, &format!("{side}-end-port"), json!(last));
        }
    }
}

/// Inserts `value` as the member `name` of the object `body`.
fn insert(body: &mut Value, name: &str, value: Value) {
    if let Some(fields) = body.as_object_mut() {
        drop(fields.insert(name.to_owned(), value));
    }
}
