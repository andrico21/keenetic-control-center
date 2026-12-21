//! Catalog-validated plans to add or remove a policy's route by domain list.
//!
//! Every name is checked against what the router lists, exactly as the router spells it,
//! before anything is sent: the policy, the domain list and the interface of an addition,
//! the route of a removal. The line carries the interface row's own id, and a removal
//! names the route by its key (the list and its next hop) and never takes another.

use alloc::vec;

use kcc_app::{permissions::Permission, workflow::CliCommand};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::{Map, Value, json};

use super::{model::PolicyDnsRoute, read};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, dns, interfaces::listed,
    planning::validate,
};

/// Plans adding (`enabled`) or removing the route `route` of the policy `name`.
///
/// A removal ignores the route's flags: the route is named by its list and its next hop.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a value that is not one safe CLI word,
/// [`DomainError::Validation`] when the route names neither a gateway nor an interface or
/// the catalog refuses a request (a firmware without the command), and
/// [`DomainError::ItemAbsent`] when the router lists no such policy, domain list or
/// interface, or, for a removal, no such route. An addition of a route the policy already
/// keeps is [`DomainError::ItemExists`]; one whose key a kept route begins with, or a
/// removal whose key another kept route begins with, is [`DomainError::ItemHidden`] or
/// [`DomainError::ItemAmbiguous`]. The read's errors are returned as they are.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan(
    router: &RouterCtx,
    name: &str,
    route: &PolicyDnsRoute,
    enabled: bool,
) -> Result<ChangeOp> {
    cli_token::validate_short(name)?;
    for word in [
        Some(&route.group),
        route.gateway.as_ref(),
        route.interface.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        cli_token::validate_short(word)?;
    }
    if route.gateway.is_none() && route.interface.is_none() {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "interface".to_owned(),
            }],
        });
    }
    let mut wanted = route.clone();
    if !enabled {
        wanted.auto = false;
        wanted.reject = false;
    }
    let context = validate(router, "ip policy", &json!({"name": name}))?;
    drop(validate(
        router,
        "ip policy dns-proxy route",
        &body(&wanted, enabled),
    )?);
    let lines = read::policy_lines(router)
        .await?
        .remove(name)
        .ok_or(DomainError::ItemAbsent)?;
    if enabled {
        wanted = listed_route(router, wanted).await?;
    }
    let leaf = validate(router, "ip policy dns-proxy route", &body(&wanted, enabled))?;
    let kept = lines
        .iter()
        .filter_map(|words| PolicyDnsRoute::from_words(words))
        .collect::<Vec<_>>();
    check_keys(&kept, &wanted, enabled)?;
    let words = if enabled {
        wanted.words()
    } else {
        wanted.key()
    };
    let line = format!(
        "{}ip policy {name} {}",
        if enabled { "" } else { "no " },
        words.join(" ")
    );
    let mut operation = ChangeOp::new(
        vec![context],
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(CliCommand::new(line, leaf)?);
    Ok(operation)
}

/// `route` with its interface in the router's own spelling, once the router lists the domain
/// list and the interface.
///
/// # Errors
///
/// [`DomainError::ItemAbsent`] when it lists either no such list or no such interface.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
async fn listed_route(router: &RouterCtx, mut route: PolicyDnsRoute) -> Result<PolicyDnsRoute> {
    let configuration = dns::read_configuration(router).await?;
    if !dns::configured::lists(router.client.log_id(), &configuration)?
        .iter()
        .any(|list| list.name == route.group)
    {
        return Err(DomainError::ItemAbsent);
    }
    if let Some(interface) = route.interface.as_deref() {
        let row = listed::read(router).await?.row(interface)?;
        route.interface = Some(row.id.as_str().to_owned());
    }
    Ok(route)
}

/// The refusal of an addition the policy already keeps (or hides) and of a removal of a route
/// it does not keep or whose key another route begins with.
///
/// # Errors
///
/// The errors [`plan`] names for the kept routes.
fn check_keys(kept: &[PolicyDnsRoute], route: &PolicyDnsRoute, enabled: bool) -> Result<()> {
    let key = route.key();
    let same = kept.iter().any(|row| row.key() == key);
    let others = kept.iter().any(|row| {
        let other = row.key();
        let nested = other.starts_with(&key) || key.starts_with(other.as_slice());
        other != key && nested
    });
    match (enabled, same, others) {
        (true, true, _) => Err(DomainError::ItemExists),
        (true, false, true) => Err(DomainError::ItemHidden),
        (false, false, _) => Err(DomainError::ItemAbsent),
        (false, true, true) => Err(DomainError::ItemAmbiguous),
        (true, false, false) | (false, true, false) => Ok(()),
    }
}

/// The catalog body of the route line.
fn body(route: &PolicyDnsRoute, enabled: bool) -> Value {
    let mut fields = Map::new();
    drop(fields.insert("group".to_owned(), json!(route.group)));
    for (member, value) in [("gateway", &route.gateway), ("interface", &route.interface)] {
        if let Some(word) = value {
            drop(fields.insert(member.to_owned(), json!(word)));
        }
    }
    if !enabled {
        drop(fields.insert("no".to_owned(), Value::Bool(true)));
    }
    Value::Object(fields)
}
