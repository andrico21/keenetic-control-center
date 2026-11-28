//! How a connection-policy change runs: the policy found on the router, the change
//! planned and applied through the policies domain's read-back, and the policies read back.

use axum::http::HeaderMap;
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    policies::{change::apply, descriptor::DESCRIPTOR},
};
use kcc_i18n::locale::Locale;
use serde::Deserialize;

use super::{
    policy_rows::{Policy, read_policies},
    policy_view::policies_region,
    reply::{Replying, gone, unread},
};
use crate::{
    authz::CurrentUser,
    markup::Rendered,
    page_kit::{
        action::Action,
        change::Applied,
        confirm::Resubmit,
        gate::Controls,
        outcome::Failure,
        read_failure::{ReadProblem, domain_problem},
        request::{Params, rendered, shown_query},
        submit::{Form, Planned, Submission},
    },
};

/// The policy an action names.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct NameQuery {
    /// The policy's name.
    #[serde(default)]
    name: String,
}

impl NameQuery {
    /// The policy's name, as typed.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

/// The policy `name` of the router, when it has it.
///
/// # Errors
///
/// Returns the message saying the router's policies, or the configured entry of this
/// policy, could not be read: no dialog or change works on a policy kcc cannot read back.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn find(domain: &RouterCtx, name: &str) -> Result<Option<Policy>, ReadProblem> {
    match read_policies(domain)
        .await?
        .into_iter()
        .find(|policy| policy.name() == name)
    {
        Some(policy) if !policy.readable() => Err(domain_problem(&DomainError::InvalidResponse)),
        found => Ok(found),
    }
}

/// The policy `name` of the router.
///
/// # Errors
///
/// Returns the failure, in `locale`, of a policy the router no longer has, or of policies
/// that could not be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn known(
    domain: &RouterCtx,
    name: &str,
    locale: Locale,
) -> Result<Policy, Failure> {
    find(domain, name)
        .await
        .map_err(|message| unread(locale, &message))?
        .ok_or_else(|| gone(locale))
}

/// The policy changes `ops`, applied in order, each read back by the policies domain.
pub(crate) fn applied(ops: Vec<ChangeOp>) -> Planned {
    let planned = ops.clone();
    Planned::working(&planned, move |changes, context| {
        Box::pin(async move {
            let mut last = None;
            for op in &ops {
                last = Some(
                    apply::apply(changes, context, op)
                        .await
                        .map_err(WorkflowError::from)?,
                );
            }
            let result = last.ok_or(WorkflowError::InvalidResponse)?;
            Ok(Applied::Cli {
                unsaved: result.unsaved,
                responses: result.responses,
            })
        })
    })
}

/// `params` submitted from `form` to `action`, answered as the routing page answers, the
/// policies read back after the change, run or failed; a confirmation sends `resubmit`.
pub(crate) fn submission<'call, F>(
    action: Action<'call>,
    (params, resubmit): (&'call Params, Resubmit),
    form: F,
) -> Submission<'call, Replying<F>>
where
    F: Form,
{
    Submission::new(action, params, Replying::new(form), resubmit).refreshing_after_failure()
}

/// The policies region read back for the page of `headers`, out of band.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(
    domain: &RouterCtx,
    (router, user): (&str, &CurrentUser),
    headers: &HeaderMap,
    locale: Locale,
) -> Option<Rendered> {
    let controls = Controls::new(user.role(), router)
        .with_operations(DESCRIPTOR.write_ops, Some(&domain.catalog));
    policies_region(domain, (router, &shown_query(headers)), (controls, locale))
        .await
        .ok()
        .and_then(|region| rendered(&region.out_of_band()))
}
