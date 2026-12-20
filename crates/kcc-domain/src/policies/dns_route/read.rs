//! The domain-list routes the router keeps in its policies, from `show rc ip policy`.

use alloc::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use super::model::PolicyDnsRoute;
use crate::{DomainError, Result, RouterCtx, policies::configured, rc_nodes};

/// The domain-list routes of one connection policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PolicyDnsRoutes {
    /// The policy's name.
    pub policy: String,
    /// Its routes by domain list.
    pub routes: Vec<PolicyDnsRoute>,
}

/// The configured command words of every connection policy, by the policy's name; an
/// answer without `ip policy` is no policy.
///
/// # Errors
///
/// Returns the read's error, or [`crate::DomainError::InvalidResponse`] when a policy's
/// entry does not read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn policy_lines(router: &RouterCtx) -> Result<BTreeMap<String, Vec<Vec<String>>>> {
    let nodes = rc_nodes::read(router, &[("ip", json!({"policy": {}}))]).await?;
    let policies = nodes
        .into_iter()
        .next()
        .flatten()
        .and_then(|ip| ip.get("policy").cloned());
    match policies {
        Some(Value::Object(entries)) => entries
            .iter()
            .map(|(name, entry)| Ok((name.clone(), configured::lines(entry)?)))
            .collect(),
        None => Ok(BTreeMap::new()),
        Some(_) => Err(DomainError::InvalidResponse),
    }
}

/// Every policy's routes by domain list; a policy without one lists none.
///
/// # Errors
///
/// Returns the read's error, or [`crate::DomainError::InvalidResponse`] when a policy's entry
/// does not read.
// NOT cancel-safe: see [`policy_lines`].
#[inline]
pub async fn routes(router: &RouterCtx) -> Result<Vec<PolicyDnsRoutes>> {
    Ok(policy_lines(router)
        .await?
        .into_iter()
        .map(|(policy, lines)| PolicyDnsRoutes {
            policy,
            routes: PolicyDnsRoute::in_lines(&lines),
        })
        .collect())
}
