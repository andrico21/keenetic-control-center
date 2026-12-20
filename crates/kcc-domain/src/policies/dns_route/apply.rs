//! Protected execution of a policy route by domain list, with a fresh read-back.

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};
use serde_json::json;

use super::{model::PolicyDnsRoute, read::policy_lines};
use crate::{ChangeOp, DomainError, Result, RouterCtx, verification};

/// What a plan sends: the policy, the route, and whether it is added.
struct Sent {
    /// The policy's name.
    policy: String,
    /// The route the line names, with the flags it carries.
    route: PolicyDnsRoute,
    /// Whether the line adds the route (it removes it otherwise).
    added: bool,
}

/// Applies the plan of [`super::plan::plan`] and reads it back.
///
/// The read-back is the router's fresh `show rc ip policy` entry of the policy: an addition
/// shows the route's exact line (a line the router could not have shown before: the plan
/// refuses a route the policy already keeps), a removal shows no line that begins with the
/// route's key, and every other line the policy kept before stays.
///
/// # Errors
///
/// Returns the change workflow's errors ([`DomainError::Workflow`]), a plan of another shape
/// ([`DomainError::InvalidResponse`]), and
/// [`WorkflowError::VerificationFailed`] naming `/ip/policy/<name>/dns-proxy/route` when the
/// read-back does not show the change or shows a neighbour gone.
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    operation: &ChangeOp,
) -> Result<CliChangeResult> {
    let sent = sent(operation)?;
    let before = lines_of(router, &sent.policy).await?;
    let request = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"domain": "policies", "name": sent.policy, "route": sent.route.group}),
    ))?;
    let result = changes.apply_cli(request).await?;
    let after = lines_of(router, &sent.policy).await?;
    if shown(&sent, &before, &after) {
        Ok(result)
    } else {
        Err(WorkflowError::VerificationFailed {
            field: format!("/ip/policy/{}/dns-proxy/route", sent.policy),
        }
        .into())
    }
}

/// The policy, route and direction the single command of `operation` sends.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for a plan that is not one policy route line.
fn sent(operation: &ChangeOp) -> Result<Sent> {
    let [command] = operation.commands.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    let line = command
        .expose_for_send()
        .map_err(|_error| DomainError::InvalidResponse)?;
    let (added, rest) = line
        .strip_prefix("no ")
        .map_or((true, line.as_str()), |positive| (false, positive));
    let mut words = rest.split_whitespace().map(str::to_owned);
    let (Some("ip"), Some("policy"), Some(policy)) = (
        words.next().as_deref(),
        words.next().as_deref(),
        words.next(),
    ) else {
        return Err(DomainError::InvalidResponse);
    };
    let route = PolicyDnsRoute::from_words(&words.collect::<Vec<_>>())
        .ok_or(DomainError::InvalidResponse)?;
    Ok(Sent {
        policy,
        route,
        added,
    })
}

/// The configured words of the policy `name`; none for a policy the router no longer lists.
///
/// # Errors
///
/// The read's errors.
// NOT cancel-safe: see [`policy_lines`].
async fn lines_of(router: &RouterCtx, name: &str) -> Result<Vec<Vec<String>>> {
    Ok(policy_lines(router).await?.remove(name).unwrap_or_default())
}

/// Whether `after` shows the change of `sent` and every line of `before` that is not the
/// route's own.
fn shown(sent: &Sent, before: &[Vec<String>], after: &[Vec<String>]) -> bool {
    let key = sent.route.key();
    let target = after.iter().any(|words| words.starts_with(&key));
    let changed = if sent.added {
        after.contains(&sent.route.words())
    } else {
        !target
    };
    changed
        && before
            .iter()
            .filter(|words| !words.starts_with(&key))
            .all(|words| after.contains(words))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use core::slice::from_ref;

    use super::{Sent, shown};
    use crate::policies::dns_route::model::PolicyDnsRoute;

    /// The words of a line given as text.
    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// The change that adds or removes `route`.
    fn sent(route: PolicyDnsRoute, added: bool) -> Sent {
        Sent {
            policy: "Policy9".to_owned(),
            route,
            added,
        }
    }

    /// An addition is shown by the route's exact line and by every line the policy kept.
    #[test]
    fn an_addition_needs_its_exact_line_and_every_neighbour() {
        let mut route = PolicyDnsRoute::through_interface("list-1", "ISP");
        route.auto = true;
        let before = vec![
            words("description x"),
            words("dns-proxy route object-group list-2 ISP"),
        ];
        let mut after = before.clone();
        after.push(route.words());
        let change = sent(route, true);

        assert!(shown(&change, &before, &after));
        let without_flag = [
            before.clone(),
            vec![words("dns-proxy route object-group list-1 ISP")],
        ]
        .concat();
        assert!(
            !shown(&change, &before, &without_flag),
            "the flag is part of the line"
        );
        assert!(
            !shown(&change, &before, &before),
            "the old state shows nothing"
        );
        let mut lost = after.clone();
        drop(lost.remove(0));
        assert!(!shown(&change, &before, &lost), "a neighbour went");
    }

    /// A removal is shown by no line beginning with the route's key and by every other line.
    #[test]
    fn a_removal_needs_the_key_gone_and_every_neighbour() {
        let route = PolicyDnsRoute::through_interface("list-1", "ISP");
        let kept = words("dns-proxy route object-group list-1 Bridge0");
        let before = vec![
            kept.clone(),
            words("dns-proxy route object-group list-1 ISP reject"),
        ];
        let change = sent(route, false);

        assert!(shown(&change, &before, from_ref(&kept)));
        assert!(
            !shown(&change, &before, &before),
            "the route is still kept, with its flag"
        );
        assert!(!shown(&change, &before, &[]), "the neighbour went too");
        assert!(shown(&change, &before, &[kept, words("description y")]));
    }
}
