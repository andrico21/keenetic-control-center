//! Assigning a keyword filter profile to a client or to a segment, and removing the assignment.
//!
//! A client is named by its MAC address as the router lists it: an assignment that exists is
//! changed or removed under the spelling its row has. A profile and a segment are named
//! exactly as the router lists them. Assigning to a segment, and taking an assignment away from
//! one, is planned at the management risk of its interface, as the application filter's is.
//! The line of a removal always names its row: the router's `no ip hotspot filter assign host`
//! without an address removes every client's assignment.

use kcc_rci::{Mac, ObjectName};

use super::{installed, profile};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    interfaces::{self, listed},
    ntce::{
        assign::{segment_risk, usable},
        line,
    },
    planning,
};

/// The lines of the assignments: `ip hotspot filter assign ...`.
const FAMILY: &[&str] = &["ip", "hotspot", "filter", "assign"];

/// How many leading words of an assignment's line name its row: `ip hotspot filter assign host
/// <mac>` or `ip hotspot filter assign interface <interface>`.
const ROW_WORDS: usize = 6;

/// Plans assigning the profile `profile` to the client `mac`.
///
/// # Errors
///
/// As [`super::plan_assign_host`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn host(router: &RouterCtx, mac: Mac, profile: &str) -> Result<ChangeOp> {
    usable(mac)?;
    let held = installed(router).await?;
    let name = profile::pick(&held, profile)?.name.clone();
    let typed = mac.to_string();
    let current = held
        .assignments
        .hosts
        .iter()
        .find(|row| row.host.eq_ignore_ascii_case(&typed));
    if current.is_some_and(|row| row.profile == name) {
        return Err(DomainError::ItemExists);
    }
    let spelled = current.map_or(typed, |row| row.host.clone());
    let operation = line::one(
        router,
        &format!(
            "ip hotspot filter assign host {} {}",
            line::name(&spelled)?,
            line::name(&name)?
        ),
    )?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// Plans removing the assignment of the client `mac`.
///
/// # Errors
///
/// As [`super::plan_remove_assign_host`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_host(
    router: &RouterCtx,
    mac: Mac,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    let typed = mac.to_string();
    let held = installed(router).await?;
    let row = planning::only(
        held.assignments
            .hosts
            .iter()
            .filter(|row| row.host.eq_ignore_ascii_case(&typed)),
    )?;
    if expected.is_some_and(|profile| profile != row.profile) {
        return Err(DomainError::ItemAbsent);
    }
    let operation = line::one(
        router,
        &format!(
            "no ip hotspot filter assign host {}",
            line::name(&row.host)?
        ),
    )?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// Plans assigning the profile `profile` to the segment `interface`, at the management risk of
/// the interface.
///
/// # Errors
///
/// As [`super::plan_assign_interface`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn interface(
    router: &RouterCtx,
    interface: &ObjectName,
    profile: &str,
) -> Result<ChangeOp> {
    let row = listed::read(router).await?.row(interface.as_str())?;
    let held = installed(router).await?;
    let name = profile::pick(&held, profile)?.name.clone();
    let current = held
        .assignments
        .interfaces
        .iter()
        .find(|assigned| assigned.interface == row.id.as_str());
    if current.is_some_and(|assigned| assigned.profile == name) {
        return Err(DomainError::ItemExists);
    }
    let verdict = interfaces::detect_management(router, &row.id).await?;
    let mut operation = line::one(
        router,
        &format!(
            "ip hotspot filter assign interface {} {}",
            line::name(row.id.as_str())?,
            line::name(&name)?
        ),
    )?;
    operation.risk = verdict.risk();
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// Plans removing the assignment of the segment `interface`.
///
/// # Errors
///
/// As [`super::plan_remove_assign_interface`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_interface(
    router: &RouterCtx,
    interface: &ObjectName,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    let listing = listed::read(router).await?;
    let name = match listing.row(interface.as_str()) {
        Ok(row) => row.id,
        Err(DomainError::ItemAbsent) => interface.clone(),
        Err(error) => return Err(error),
    };
    let held = installed(router).await?;
    let row = planning::only(
        held.assignments
            .interfaces
            .iter()
            .filter(|assigned| assigned.interface == name.as_str()),
    )?;
    if expected.is_some_and(|profile| profile != row.profile) {
        return Err(DomainError::ItemAbsent);
    }
    let mut operation = line::one(
        router,
        &format!(
            "no ip hotspot filter assign interface {}",
            line::name(&row.interface)?
        ),
    )?;
    operation.risk = segment_risk(router, &listing, &row.interface).await?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}
