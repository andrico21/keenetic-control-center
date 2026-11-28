//! Protected connection-policy execution with fresh read-back verification.

use kcc_app::workflow::{ChangeSet, CliChangeResult, WorkflowError};
use kcc_catalog::ValidatedRequest;
use serde_json::{Value, json};

use super::render;
use crate::{ChangeOp, DomainError, Result, RouterCtx, policies::configured};

/// Applies a policy plan and verifies it against a fresh `show rc` read.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit
/// ([`DomainError::Workflow`]), when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]), or when the read-back does not show the change
/// ([`WorkflowError::VerificationFailed`], naming `/ip/policy/<name>/permit/order` when a
/// permit with an order is shown without that order).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    operation: &ChangeOp,
) -> Result<CliChangeResult> {
    let context = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let name = context
        .value()
        .get("name")
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)?;
    let result = changes.apply_cli(render::request(operation)?).await?;
    let commands = policy_commands(router, name).await?;
    let unshown = match (operation.requests.as_slice(), commands.as_deref()) {
        ([only], found) if only.value().get("no") == Some(&Value::Bool(true)) => {
            found.is_some().then(|| format!("/ip/policy/{name}"))
        }
        ([_], found) => found.is_none().then(|| format!("/ip/policy/{name}")),
        ([_, leaf], Some(rows)) => unshown_leaf(name, leaf, rows)?,
        _ => Some(format!("/ip/policy/{name}")),
    };
    if let Some(field) = unshown {
        return Err(WorkflowError::VerificationFailed { field }.into());
    }
    Ok(result)
}

/// The command words configured under the policy `name`, or `None` when it is absent;
/// both shapes of a policy entry read through [`configured::lines`].
///
/// # Errors
///
/// Returns [`DomainError::Rci`] or [`DomainError::InvalidResponse`] when the running
/// configuration cannot be read.
// NOT cancel-safe: it only reads the running configuration, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn policy_commands(router: &RouterCtx, name: &str) -> Result<Option<Vec<Vec<String>>>> {
    let response = router.client.show_rc(json!({"ip":{"policy":{}}})).await?;
    response
        .configuration_tree()
        .pointer("/ip/policy")
        .and_then(|value| value.get(name))
        .map(configured::lines)
        .transpose()
}

/// The field of the leaf request `leaf` that the configured `rows` of `name` do not show.
///
/// It is `None` when they show it. A setting is shown by its exact line, and its removal
/// by the absence of every line of the setting, whatever value it holds. A permit with an
/// order is shown only by a line with that order: the 5.1.10 object form has no order
/// member, and its rows' positions are not read as orders, since whether an order counts
/// from 0 or from 1 is unproven, so such a permit fails on its order rather than verifying
/// on the interface alone.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan does not have the expected shape.
fn unshown_leaf(
    name: &str,
    leaf: &ValidatedRequest,
    rows: &[Vec<String>],
) -> Result<Option<String>> {
    let expected = render::expected_leaf(leaf)?;
    let (negated, positive) = match expected.split_first() {
        Some((first, rest)) if first == "no" => (true, rest),
        _ => (false, expected.as_slice()),
    };
    let key = positive
        .get(..render::key_length(leaf)?)
        .ok_or(DomainError::InvalidResponse)?;
    let mut setting = rows.iter().filter(|row| row.starts_with(key));
    let shown = if negated {
        setting.next().is_none()
    } else {
        rows.iter().any(|row| row.as_slice() == positive)
    };
    Ok(if shown {
        None
    } else if !negated
        && leaf.path == "ip policy permit"
        && positive.len() > key.len()
        && setting.next().is_some()
    {
        Some(format!("/ip/policy/{name}/permit/order"))
    } else {
        Some(format!("/ip/policy/{name}"))
    })
}
