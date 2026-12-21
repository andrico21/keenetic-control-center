//! Assigning an application filter profile to a client or to a segment, and removing the
//! assignment.
//!
//! A client is named by its MAC address as the router lists it: an assignment that exists is
//! changed or removed under the spelling its row has. A profile is named exactly as the router
//! lists it, and an empty whitelist is not assigned: it would block everything of its
//! assignee. Assigning to a segment is planned at the management risk of its interface, since
//! the filter acts on the traffic of every client behind it. The line of a removal always names
//! its row: the router's `no ntce filter assign host` without an address removes every client's
//! assignment.

use kcc_catalog::Risk;
use kcc_rci::{Mac, ObjectName};

use super::{
    configured::{self, Configuration},
    line, profile,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    interfaces::{self, listed},
    planning,
};

/// The lines of the assignments: `ntce filter assign ...`.
const FAMILY: &[&str] = &["ntce", "filter", "assign"];

/// How many leading words of an assignment's line name its row: `ntce filter assign host
/// <mac>` or `ntce filter assign interface <interface>`.
const ROW_WORDS: usize = 5;

/// The listed profile `name`, once it is one that can be assigned.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no profile of that name and
/// [`DomainError::Validation`] with an invalid `profile` member for a whitelist that names
/// nothing.
fn assignable(held: &Configuration, name: &str) -> Result<String> {
    let found = profile::pick(held, name)?;
    let rules = found.applications.len().saturating_add(found.groups.len());
    if profile::allows_nothing(found.kind.as_deref(), rules) {
        return Err(line::invalid("profile"));
    }
    Ok(found.name.clone())
}

/// Refuses an address no client has: a broadcast, a multicast or an all-zero address.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an invalid `mac` member.
pub(super) fn usable(mac: Mac) -> Result<()> {
    let octets = mac.octets();
    if octets.first().is_some_and(|first| first & 1 == 1) || octets == [0; 6] {
        return Err(line::invalid("mac"));
    }
    Ok(())
}

/// Plans assigning the profile `profile` to the client `mac`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such profile,
/// [`DomainError::ItemExists`] when the client already has it, [`DomainError::Validation`] for
/// an address no client has, an empty whitelist and a line the catalog refuses, and the read's
/// errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn host(router: &RouterCtx, mac: Mac, profile: &str) -> Result<ChangeOp> {
    usable(mac)?;
    let held = configured::read(router).await?;
    let name = assignable(&held, profile)?;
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
            "ntce filter assign host {} {}",
            line::name(&spelled)?,
            line::name(&name)?
        ),
    )?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// Plans removing the assignment of the client `mac`; when `expected` names a profile, the
/// client must have that one.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no assignment of `mac`, or one of
/// another profile than `expected`, [`DomainError::Validation`] when the catalog refuses the
/// line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_host(
    router: &RouterCtx,
    mac: Mac,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    let typed = mac.to_string();
    let held = configured::read(router).await?;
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
        &format!("no ntce filter assign host {}", line::name(&row.host)?),
    )?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// Plans assigning the profile `profile` to the segment `interface`, at the management risk
/// of the interface.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such interface or profile,
/// [`DomainError::ItemExists`] when the segment already has the profile,
/// [`DomainError::Validation`] for an empty whitelist and a line the catalog refuses, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn interface(
    router: &RouterCtx,
    interface: &ObjectName,
    profile: &str,
) -> Result<ChangeOp> {
    let row = listed::read(router).await?.row(interface.as_str())?;
    let held = configured::read(router).await?;
    let name = assignable(&held, profile)?;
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
            "ntce filter assign interface {} {}",
            line::name(row.id.as_str())?,
            line::name(&name)?
        ),
    )?;
    operation.risk = verdict.risk();
    line::around(router, operation, FAMILY, ROW_WORDS).await
}

/// The risk of changing what the filter does for the segment `interface` of an assignment.
///
/// It is the management risk of the interface when `listing` lists it, and a management change
/// for a name the router no longer lists, since nothing proves it is not the segment kcc's
/// connection runs through.
///
/// # Errors
///
/// Returns the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn segment_risk(
    router: &RouterCtx,
    listing: &listed::Listing,
    interface: &str,
) -> Result<Risk> {
    match listing.row(interface) {
        Ok(row) => Ok(interfaces::detect_management(router, &row.id).await?.risk()),
        Err(DomainError::ItemAbsent) => Ok(Risk::Management),
        Err(error) => Err(error),
    }
}

/// Plans removing the assignment of the segment `interface`.
///
/// The risk is that of [`segment_risk`].
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no assignment of the interface,
/// or one of another profile than `expected`, [`DomainError::Validation`] when the catalog
/// refuses the line, and the read's errors.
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
    let held = configured::read(router).await?;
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
            "no ntce filter assign interface {}",
            line::name(&row.interface)?
        ),
    )?;
    operation.risk = segment_risk(router, &listing, &row.interface).await?;
    line::around(router, operation, FAMILY, ROW_WORDS).await
}
