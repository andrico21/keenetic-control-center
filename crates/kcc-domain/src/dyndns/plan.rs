//! Plans for one profile the router lists: setting or clearing an option, removing it.
//!
//! A line that names a profile the router does not list would create it, so every plan first
//! reads the profiles and requires the name, in the router's own spelling, to be listed. The
//! risk of a change is a management change, with the recovery bracket, when the domain of
//! the profile is the name kcc reaches the router by. The other profiles are read back too: a
//! router that drops them with the change does not verify it.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::json;

use super::{
    models::Profile,
    read::profiles,
    setting::{Field, Setting, clear_line, config, set_line},
    values::ProfileName,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, planning::validate};

/// The profile `name` and the profiles beside it, as the router lists them.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the listing is private to the profile plans; they read it beside it"
)]
pub(super) struct Listed {
    /// The profile the plan changes.
    pub(super) profile: Profile,
    /// The profiles beside it.
    pub(super) others: Vec<Profile>,
}

/// The profile `name`, spelled exactly as the router lists it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no profile of that name (a
/// spelling in another letter case is not that name), and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn listed(router: &RouterCtx, name: &ProfileName) -> Result<Listed> {
    let (named, others): (Vec<_>, Vec<_>) = profiles(router)
        .await?
        .into_iter()
        .partition(|profile| profile.name == name.as_str());
    let [profile] = <[Profile; 1]>::try_from(named).map_err(|_named| DomainError::ItemAbsent)?;
    Ok(Listed { profile, others })
}

/// The read-back that every profile beside the changed one stays: each that has an option
/// set (a profile with none may not be printed at all).
pub(super) fn neighbours(others: &[Profile]) -> Vec<VerificationSpec> {
    others
        .iter()
        .filter(|profile| profile.is_set_up())
        .map(|profile| {
            config(
                ["dyndns", "profile", profile.name.as_str()]
                    .map(|word| json!(word))
                    .to_vec(),
                true,
            )
        })
        .collect()
}

/// The risk of changing `profile`: a management change when its domain is the name kcc
/// reaches the router by.
pub(super) fn risk(router: &RouterCtx, profile: &Profile) -> Risk {
    let host = router.client.router_url().host();
    let reached = profile
        .domain
        .as_deref()
        .zip(host.as_deref())
        .is_some_and(|(domain, found)| {
            found
                .trim_suffix('.')
                .eq_ignore_ascii_case(domain.trim_suffix('.'))
        });
    if reached {
        Risk::Management
    } else {
        Risk::Write
    }
}

/// The plan of one line and the read-backs that go with it.
fn single(line: super::setting::Line, others: &[Profile], risk: Risk) -> ChangeOp {
    let mut verify = line.verify;
    verify.extend(neighbours(others));
    let mut operation = ChangeOp::new(Vec::new(), verify, risk, Permission::Write, false);
    operation.push(line.command);
    operation
}

/// Plans setting `setting` on the profile `name`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line (an unknown
/// service, a password that is empty, over 256 bytes or has a control character),
/// [`DomainError::InvalidCliToken`] for a value that is not one CLI word,
/// [`DomainError::ItemAbsent`] when the router lists no such profile, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_set(
    router: &RouterCtx,
    name: &ProfileName,
    setting: &Setting,
) -> Result<ChangeOp> {
    let built = set_line(router, name, setting)?;
    let found = listed(router, name).await?;
    Ok(single(built, &found.others, risk(router, &found.profile)))
}

/// Plans clearing the option `field` of the profile `name`.
///
/// # Errors
///
/// As [`plan_set`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_clear(router: &RouterCtx, name: &ProfileName, field: Field) -> Result<ChangeOp> {
    let built = clear_line(router, name, field)?;
    let found = listed(router, name).await?;
    Ok(single(built, &found.others, risk(router, &found.profile)))
}

/// The plan of the removal of the profile `name`, whatever its risk: the line, the read-back
/// that no line of the profile is left and that every other profile stays.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the router's catalog lacks the command.
pub(super) fn removal(
    router: &RouterCtx,
    name: &ProfileName,
    others: &[Profile],
    risk: Risk,
) -> Result<ChangeOp> {
    let validated = validate(
        router,
        "dyndns profile",
        &json!({"name": name.as_str(), "no": true}),
    )?;
    let command = ValidatedCli::new(format!("no dyndns profile {name}"), validated)?;
    let mut verify = vec![config(
        ["dyndns", "profile", name.as_str()]
            .map(|word| json!(word))
            .to_vec(),
        false,
    )];
    verify.extend(neighbours(others));
    let mut operation = ChangeOp::new(Vec::new(), verify, risk, Permission::Write, false);
    operation.push(command);
    Ok(operation)
}

/// Plans removing the profile `name`, with everything it holds.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no profile of that name,
/// [`DomainError::Validation`] when the router's catalog lacks the command, and the read's
/// error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_remove(router: &RouterCtx, name: &ProfileName) -> Result<ChangeOp> {
    let found = listed(router, name).await?;
    removal(router, name, &found.others, risk(router, &found.profile))
}
