//! The connection policies of the policies view.
//!
//! The router's `show ip policy` answer and the configured `ip policy` lines of `show rc`
//! are joined by name, each policy with its permitted interfaces in order and multipath. A
//! policy whose configured entry cannot be read is still listed, marked unreadable, so one
//! such entry hides neither the other policies nor their actions.

use kcc_domain::{
    DomainError, RouterCtx,
    policies::{
        configured::lines as policy_lines, dns_route::model::PolicyDnsRoute, model::PolicyState,
        read,
    },
};
use serde_json::{Value, json};

use super::route_rows::text_key;
use crate::{
    page_kit::read_failure::{ReadProblem, domain_problem},
    table::{
        Direction, Sort,
        rows::{Row, SortKey},
    },
};

/// The configured lines of one policy, or why its entry could not be read.
pub(crate) type Configured = Result<Vec<Vec<String>>, DomainError>;

/// One interface a policy may use, and its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Permit {
    /// The interface.
    interface: String,
    /// Its order; lower first.
    order: Option<u32>,
}

impl Permit {
    /// The interface.
    pub(crate) fn interface(&self) -> &str {
        &self.interface
    }

    /// Its order.
    pub(crate) const fn order(&self) -> Option<u32> {
        self.order
    }
}

/// One connection policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    /// Policy name.
    name: String,
    /// Description.
    description: Option<String>,
    /// Permitted interfaces, lowest order first.
    permits: Vec<Permit>,
    /// Whether multipath is on.
    multipath: bool,
    /// Its routes by domain list.
    dns_routes: Vec<PolicyDnsRoute>,
    /// Whether its configured entry could be read; an unreadable policy lists no
    /// interfaces and takes no change.
    readable: bool,
}

impl Policy {
    /// Policy name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Description.
    pub(crate) fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Permitted interfaces, lowest order first.
    pub(crate) fn permits(&self) -> &[Permit] {
        &self.permits
    }

    /// Whether multipath is on.
    pub(crate) const fn multipath(&self) -> bool {
        self.multipath
    }

    /// Its routes by domain list.
    pub(crate) fn dns_routes(&self) -> &[PolicyDnsRoute] {
        &self.dns_routes
    }

    /// Whether its configured entry could be read.
    pub(crate) const fn readable(&self) -> bool {
        self.readable
    }

    /// The order of `interface` in the policy, when it is permitted.
    pub(crate) fn permit(&self, interface: &str) -> Option<&Permit> {
        self.permits
            .iter()
            .find(|permit| permit.interface == interface)
    }

    /// The policy `name` from its runtime state and configured lines `entry`, or from its
    /// state alone, marked unreadable, when its configured entry could not be read.
    fn joined(name: String, state: Option<&PolicyState>, entry: Option<&[Vec<String>]>) -> Self {
        let readable = entry.is_some();
        let lines = entry.unwrap_or_default();
        let configured = lines.iter().find_map(|words| match words.as_slice() {
            [keyword, text] if keyword == "description" => Some(text.clone()),
            _ => None,
        });
        let mut permits: Vec<Permit> = lines
            .iter()
            .filter_map(|words| match words.as_slice() {
                [permit, global, interface, rest @ ..]
                    if permit == "permit" && global == "global" =>
                {
                    let order = match rest {
                        [keyword, number] if keyword == "order" => number.parse().ok(),
                        _ => None,
                    };
                    Some(Permit {
                        interface: interface.clone(),
                        order,
                    })
                }
                _ => None,
            })
            .collect();
        permits.sort_by_key(|permit| permit.order.unwrap_or(u32::MAX));
        Self {
            description: configured.or_else(|| state?.description.clone()),
            multipath: lines.iter().any(|words| words == &["multipath"])
                || state.is_some_and(|found| found.multipath == Some(true)),
            permits,
            dns_routes: PolicyDnsRoute::in_lines(lines),
            name,
            readable,
        }
    }
}

impl Row for Policy {
    const COLUMNS: &'static [&'static str] = &["name", "description", "multipath"];

    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        match column {
            "description" => text_key(self.description()),
            "multipath" => SortKey::Number(i128::from(self.multipath)),
            _ => SortKey::text(&self.name),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        self.name.to_lowercase().contains(needle)
            || self
                .description()
                .is_some_and(|text| text.to_lowercase().contains(needle))
            || self
                .permits
                .iter()
                .any(|permit| permit.interface.to_lowercase().contains(needle))
            || self
                .dns_routes
                .iter()
                .any(|route| route.group.to_lowercase().contains(needle))
    }
}

/// The router's connection policies, by name.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn read_policies(domain: &RouterCtx) -> Result<Vec<Policy>, ReadProblem> {
    let unreachable = |error: &DomainError| {
        tracing::warn!(%error, "routing page: policies unavailable");
        domain_problem(error)
    };
    let states = read::policies(domain)
        .await
        .map_err(|error| unreachable(&error))?;
    let configured = configured(domain)
        .await
        .map_err(|error| unreachable(&error))?;
    let mut names: Vec<String> = states
        .iter()
        .filter_map(|state| state.name.clone())
        .chain(configured.iter().map(|(name, _)| name.clone()))
        .collect();
    names.sort();
    names.dedup();
    Ok(names
        .into_iter()
        .map(|name| {
            let state = states
                .iter()
                .find(|found| found.name.as_deref() == Some(name.as_str()));
            let lines = match configured.iter().find(|(found, _)| *found == name) {
                None => Some(&[][..]),
                Some((_, Ok(lines))) => Some(lines.as_slice()),
                Some((_, Err(error))) => {
                    tracing::warn!(%error, "routing page: a configured policy is unreadable");
                    None
                }
            };
            Policy::joined(name, state, lines)
        })
        .collect())
}

/// The configured lines of every policy, from `show rc ip policy`: each policy's rows of
/// command words, or its object, read through [`policy_lines`], or why that policy's
/// entry could not be read.
///
/// # Errors
///
/// Returns the router error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn configured(
    domain: &RouterCtx,
) -> Result<Vec<(String, Configured)>, DomainError> {
    let response = domain.client.show_rc(json!({"ip": {"policy": {}}})).await?;
    let Some(Value::Object(policies)) = response.configuration_tree().pointer("/ip/policy") else {
        return Ok(Vec::new());
    };
    Ok(policies
        .iter()
        .map(|(name, entry)| (name.clone(), policy_lines(entry)))
        .collect())
}
