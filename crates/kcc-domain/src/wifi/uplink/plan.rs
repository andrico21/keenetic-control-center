//! The plan of a connection: the lines that build it and the one that brings the station up,
//! each read back.
//!
//! The router runs every line of a batch whatever an earlier line did, so a connection sent
//! as one batch can end up up with its password refused. The lines that build the connection
//! therefore go as one change, built down and read back; bringing it up is a second change,
//! read back against everything the build set.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::{Value, json};

use super::{Uplink, read, spec::UplinkSpec};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    ntce::line::{NEIGHBOURS, invalid},
    planning::validate,
    verification::{self, config_spec},
    vpn_clients::change,
};

/// What an addition sends: the build, and the line that brings the station up.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the addition; its executor beside it reads the changes"
)]
pub(super) struct Planned {
    /// The lines that build the connection, down.
    pub(super) build: ChangeOp,
    /// The line that brings the station up, read back against everything the build set.
    pub(super) enable: ChangeOp,
}

/// The listed station spelled exactly `typed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no station of that name.
pub(super) fn listed<'rows>(rows: &'rows [Uplink], typed: &str) -> Result<&'rows Uplink> {
    rows.iter()
        .find(|row| row.id == typed)
        .ok_or(DomainError::ItemAbsent)
}

/// Refuses a command this router's catalog lacks: the line would be refused by the router.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming the command.
fn available(router: &RouterCtx, path: &str) -> Result<()> {
    if router.catalog.lacks(path) {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: path.to_owned(),
            }],
        });
    }
    Ok(())
}

/// A line of the station `id`: the catalog request, and the line beneath the station's context.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a command the router lacks or a value the catalog
/// refuses, and [`DomainError::InvalidCliToken`] for a name that is not one safe CLI word.
pub(super) fn line(
    router: &RouterCtx,
    id: &str,
    path: &str,
    body: &Value,
    tail: &str,
) -> Result<ValidatedCli> {
    available(router, path)?;
    let validated = validate(router, path, body)?;
    Ok(ValidatedCli::new(
        format!("interface {}{tail}", cli_token::token(id)?),
        validated,
    )?)
}

/// The read-backs that the configured stations beside `except` are still configured.
///
/// Only the first [`NEIGHBOURS`] are read back, since every read-back downloads the whole
/// configuration. A station that holds no connection has no part in the configuration to keep.
pub(super) fn neighbours(rows: &[Uplink], except: &str) -> Vec<VerificationSpec> {
    rows.iter()
        .filter(|row| row.id != except && row.is_configured())
        .take(NEIGHBOURS)
        .map(|row| config_spec(vec![json!("interface"), json!(row.id)], 2, true))
        .collect()
}

/// The request of `operation`, one step of the plan of the station `id`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
pub(super) fn request(operation: &ChangeOp, step: &str, id: &str) -> Result<CliChangeRequest> {
    verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "uplink", "step": step, "name": id}),
    ))
}

/// Plans the connection of `spec` against the stations `rows` the router has.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a field breaks a rule or the catalog lacks a
/// command or refuses a value, [`DomainError::ItemAbsent`] when the router lists no station
/// spelled as the spec's, and [`DomainError::ItemExists`] when the station already holds a
/// connection.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) fn build(router: &RouterCtx, spec: &UplinkSpec, rows: &[Uplink]) -> Result<Planned> {
    if let Some(field) = spec.invalid_fields().first() {
        return Err(invalid(field.name()));
    }
    let id = listed(rows, spec.station.as_str())?.id.as_str();
    if rows.iter().any(|row| row.id == id && row.is_configured()) {
        return Err(DomainError::ItemExists);
    }
    let mut lines = vec![line(
        router,
        id,
        "interface ssid",
        &json!({"ssid": spec.ssid}),
        &format!(" ssid {}", cli_token::quoted(&spec.ssid)?),
    )?];
    if let Some(path) = spec.security.command() {
        let word = spec.security.word();
        lines.push(line(
            router,
            id,
            path,
            &json!({}),
            &format!(" encryption {word}"),
        )?);
    }
    let stored = match &spec.password {
        Some(password) => {
            available(router, "interface authentication wpa-psk")?;
            let validated = router
                .catalog
                .validate_secret("interface authentication wpa-psk", "psk", password.clone())
                .map_err(|issues| DomainError::Validation { issues })?;
            let prefix = format!("interface {} authentication wpa-psk", cli_token::token(id)?);
            lines.push(
                ValidatedCli::from_template(validated, &format!("{prefix} {{/psk}}"))
                    .map_err(|_error| DomainError::InvalidCliToken)?,
            );
            Some(prefix)
        }
        None => None,
    };
    if let Some(text) = &spec.description {
        lines.push(line(
            router,
            id,
            "interface description",
            &json!({"description": text}),
            &format!(" description {}", cli_token::quoted_text(text)?),
        )?);
    }
    let plain: Vec<_> = lines
        .iter()
        .filter(|command| !command.validated().has_secrets())
        .cloned()
        .collect();
    let mut verify = verification::complete(CliChangeRequest::new(
        plain,
        Vec::new(),
        Permission::Write,
        json!({}),
    ))?
    .verify;
    verify.extend(stored.map(VerificationSpec::replaced));
    verify.extend(neighbours(rows, id));
    let up = line(router, id, "interface up", &json!({}), " up")?;
    let mut enabling = verification::complete(CliChangeRequest::new(
        vec![up.clone()],
        Vec::new(),
        Permission::Write,
        json!({}),
    ))?
    .verify;
    enabling.extend(verify.iter().map(verification::still_held));
    let mut building = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    for command in lines {
        building.push(command);
    }
    let mut enable = ChangeOp::new(Vec::new(), enabling, Risk::Write, Permission::Write, false);
    enable.push(up);
    Ok(Planned {
        build: building,
        enable,
    })
}

/// Plans the connection as one operation: the lines of the build and of the enabling, at the
/// risk the topology gives them.
///
/// # Errors
///
/// As [`build`], and the topology read's errors.
// NOT cancel-safe: see [`build`].
pub(super) async fn whole(router: &RouterCtx, spec: &UplinkSpec) -> Result<ChangeOp> {
    let rows = read::uplinks(router).await?;
    let planned = build(router, spec, &rows)?;
    let mut whole = ChangeOp::new(
        Vec::new(),
        planned.build.verify.clone(),
        Risk::Write,
        Permission::Write,
        false,
    );
    for command in planned
        .build
        .commands
        .into_iter()
        .chain(planned.enable.commands)
    {
        whole.push(command);
    }
    whole.verify.extend(planned.enable.verify);
    change::classify(router, whole).await
}
