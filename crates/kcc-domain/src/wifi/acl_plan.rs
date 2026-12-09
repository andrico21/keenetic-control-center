//! Plans for a wireless access list: its type, one client address, the whole list.
//!
//! A line that names an interface the router does not list as a segment or an access point
//! would create an interface context, so every plan first reads the lists and requires the
//! name, in the router's own spelling, to be one. An address is read back from the exact
//! interface it was written under, and the type and a sample of the other addresses of that
//! interface stay read back too, so a router that acknowledges the line and keeps the old
//! state, or drops the rest of the list, does not verify the change.
//!
//! A change that can shut a client out is a management change, with the recovery bracket,
//! when the interface may carry kcc's own connection: switching to a whitelist or a
//! blacklist, adding to a blacklist, removing from a whitelist, clearing a whitelist, and any
//! of these on a list whose type the router does not report. Switching to a whitelist over a
//! list with no address shuts out every client of the interface, so it is a management change
//! on any interface. Loosening a list cannot cut anyone off and is a write.

use alloc::{format, vec};

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use serde_json::json;

use super::acl::{Acl, AclAddress, AclType, read};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, interfaces,
    planning::{only, validate},
};

mod readback;

/// The list of the interface `name`, spelled exactly as the router lists it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no segment or access point of
/// that name (a spelling in another letter case is not that name), and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, name: &ObjectName) -> Result<Acl> {
    only(
        read(router)
            .await?
            .into_iter()
            .filter(|acl| acl.interface == name.as_str()),
    )
}

/// The risk of a change to `acl` that `shuts_out` clients: a management change when the
/// interface may carry kcc's connection, else a write.
///
/// # Errors
///
/// Returns the topology read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
async fn risk(router: &RouterCtx, name: &ObjectName, shuts_out: bool) -> Result<Risk> {
    if shuts_out {
        Ok(interfaces::detect_management(router, name).await?.risk())
    } else {
        Ok(Risk::Write)
    }
}

/// The plan of `commands` on `name` with their read-back.
fn plan(commands: Vec<ValidatedCli>, verify: Vec<VerificationSpec>, risk: Risk) -> ChangeOp {
    let mut operation = ChangeOp::new(Vec::new(), verify, risk, Permission::Write, false);
    for command in commands {
        operation.push(command);
    }
    operation
}

/// Plans setting the type of the list of the interface `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such segment or access
/// point, [`DomainError::Validation`] when the router's catalog lacks the command, and the
/// read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_acl_type(
    router: &RouterCtx,
    name: &ObjectName,
    mode: AclType,
) -> Result<ChangeOp> {
    let validated = validate(
        router,
        "interface mac access-list type",
        &json!({"type": mode.word()}),
    )?;
    let acl = listed(router, name).await?;
    let command = ValidatedCli::new(
        format!("interface {name} mac access-list type {}", mode.word()),
        validated,
    )?;
    let mut verify = vec![readback::config_listed(
        readback::words(name.as_str(), "type", mode.word()),
        true,
    )];
    verify.extend(
        readback::kept(&acl, &[])
            .into_iter()
            .filter(|spec| !readback::is_type(spec)),
    );
    let class = if mode == AclType::Permit && acl.addresses.is_empty() {
        Risk::Management
    } else {
        risk(router, name, mode != AclType::None).await?
    };
    Ok(plan(vec![command], verify, class))
}

/// Plans adding the client `address` to the list of the interface `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such segment or access
/// point, [`DomainError::Validation`] when the address is already listed or the router's
/// catalog lacks the command, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_acl_add(
    router: &RouterCtx,
    name: &ObjectName,
    address: &AclAddress,
) -> Result<ChangeOp> {
    let validated = validate(
        router,
        "interface mac access-list address",
        &json!({"address": address.as_str()}),
    )?;
    let acl = listed(router, name).await?;
    if acl.listed(address).is_some() {
        return Err(DomainError::Validation {
            issues: vec![kcc_catalog::ValidationIssue::InvalidValue {
                field: "address".to_owned(),
            }],
        });
    }
    let command = ValidatedCli::new(
        format!(
            "interface {name} mac access-list address {}",
            address.as_str()
        ),
        validated,
    )?;
    let mut verify = vec![readback::config_listed(
        readback::words(name.as_str(), "address", address.as_str()),
        true,
    )];
    verify.extend(readback::kept(&acl, &[]));
    let shuts_out = matches!(acl.mode, Some(AclType::Deny) | None);
    Ok(plan(
        vec![command],
        verify,
        risk(router, name, shuts_out).await?,
    ))
}

/// The line that removes `listed` from the list of the interface `name`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the router's catalog lacks the command.
fn removal(router: &RouterCtx, name: &ObjectName, listed: &str) -> Result<ValidatedCli> {
    let validated = validate(
        router,
        "interface mac access-list address",
        &json!({"address": listed, "no": true}),
    )?;
    Ok(ValidatedCli::new(
        format!("no interface {name} mac access-list address {listed}"),
        validated,
    )?)
}

/// Plans removing the client `address` from the list of the interface `name`.
///
/// The address is sent as the router lists it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such segment or access
/// point, or lists the address on no such interface, [`DomainError::Validation`] when the
/// router's catalog lacks the command, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_acl_remove(
    router: &RouterCtx,
    name: &ObjectName,
    address: &AclAddress,
) -> Result<ChangeOp> {
    let acl = listed(router, name).await?;
    let on_list = acl.listed(address).ok_or(DomainError::ItemAbsent)?;
    let command = removal(router, name, on_list)?;
    let mut verify = vec![readback::config_listed(
        readback::words(name.as_str(), "address", on_list),
        false,
    )];
    verify.extend(readback::kept(&acl, &[on_list]));
    let shuts_out = matches!(acl.mode, Some(AclType::Permit) | None);
    Ok(plan(
        vec![command],
        verify,
        risk(router, name, shuts_out).await?,
    ))
}

/// Plans clearing the list of the interface `name`: every address is removed, the type stays.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such segment or access point
/// or its list holds no address, [`DomainError::Validation`] when the router's catalog lacks
/// the command, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_acl_clear(router: &RouterCtx, name: &ObjectName) -> Result<ChangeOp> {
    let acl = listed(router, name).await?;
    if acl.addresses.is_empty() {
        return Err(DomainError::ItemAbsent);
    }
    let commands = acl
        .addresses
        .iter()
        .map(|address| removal(router, name, address))
        .collect::<Result<Vec<_>>>()?;
    let mut verify = vec![readback::config_listed(
        readback::words(name.as_str(), "address", ""),
        false,
    )];
    verify.extend(readback::kept(
        &Acl {
            addresses: Vec::new(),
            ..acl.clone()
        },
        &[],
    ));
    let shuts_out = matches!(acl.mode, Some(AclType::Permit) | None);
    Ok(plan(commands, verify, risk(router, name, shuts_out).await?))
}

/// Converts the plan of an access-list change into a protected CLI request.
#[inline]
#[must_use]
pub fn acl_change_request(name: &ObjectName, operation: &ChangeOp) -> CliChangeRequest {
    CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "wifi.acl", "interface": name.as_str()}),
    )
}
