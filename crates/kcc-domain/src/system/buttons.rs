//! What a button press runs: binding a handler to a press and removing it.
//!
//! Catalog: `system button <button> on <action> do <handler>` with a `no` form; a handler
//! that restarts or resets the router is destructive. The maps the presses and handlers are
//! read from are in [`super::indicators`].

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;

use super::setting::{self, checked, without, words};
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token};

/// Whether running `handler` restarts or resets the router: binding it is destructive.
#[inline]
#[must_use]
pub fn destructive_handler(handler: &str) -> bool {
    matches!(handler, "FactoryReset" | "Reboot")
}

/// The write operation of the system descriptor that binds `handler`.
#[inline]
#[must_use]
pub fn button_operation(handler: &str) -> &'static str {
    if destructive_handler(handler) {
        "button_destructive"
    } else {
        "button"
    }
}

/// Plans running `handler` on `action` of `button`.
///
/// A handler that restarts or resets the router needs the destructive permission.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one word and
/// [`DomainError::Validation`] when the catalog refuses the line (a button, press or handler
/// it does not list).
#[inline]
pub fn plan_button(
    router: &RouterCtx,
    button: &str,
    action: &str,
    handler: &str,
) -> Result<ChangeOp> {
    for word in [button, action, handler] {
        cli_token::validate(word)?;
    }
    let line = format!("system button {button} on {action} do {handler}");
    let (permission, risk) = if destructive_handler(handler) {
        (Permission::Destructive, Some(Risk::Destructive))
    } else {
        (Permission::Write, None)
    };
    let mut operation = setting::plan(router, &line, permission)?;
    if let Some(floor) = risk {
        operation.risk = operation.risk.max(floor);
    }
    checked(operation, &[])
}

/// Plans removing the handler of `action` on `button` (`no system button <button> on
/// <action>`), leaving every other press as it is.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the press has no handler of its own configured
/// (nothing is sent), and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_button_removal(
    router: &RouterCtx,
    button: &str,
    action: &str,
) -> Result<ChangeOp> {
    cli_token::validate(button)?;
    cli_token::validate(action)?;
    let lines = setting::running_lines(router).await?;
    let own = words(&["system", "button", button, "on", action]);
    let bound = setting::starting(&lines, &["system", "button", button, "on", action, "do"])
        .next()
        .ok_or(DomainError::ItemAbsent)?;
    let operation = setting::plan(router, &format!("no {}", own.join(" ")), Permission::Write)?;
    let kept: Vec<Vec<String>> = setting::starting(&lines, &["system", "button"])
        .filter(|line| !line.starts_with(&own) && line.as_slice() != bound.as_slice())
        .cloned()
        .collect();
    Ok(without(
        operation,
        &words(&["system", "button", button, "on", action, "do"]),
        &kept,
    ))
}
