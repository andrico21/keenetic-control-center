//! Plans that act on a connection the router lists: removing it and bringing it up or down.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use super::{Tunnel, TunnelSwitch, read};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, ntce::line::NEIGHBOURS,
    planning::validate, verification::config_spec, vpn_clients::change,
};

/// The read-backs that the connections beside `except` are still configured: the first
/// [`NEIGHBOURS`] of them, since every read-back downloads the whole configuration.
pub(super) fn neighbours(rows: &[Tunnel], except: &str) -> Vec<VerificationSpec> {
    rows.iter()
        .filter(|row| row.id != except)
        .take(NEIGHBOURS)
        .map(|row| config_spec(vec![json!("interface"), json!(row.id)], 2, true))
        .collect()
}

/// The listed connection spelled exactly `typed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no connection of that name.
fn listed<'rows>(rows: &'rows [Tunnel], typed: &str) -> Result<&'rows Tunnel> {
    rows.iter()
        .find(|row| row.id == typed)
        .ok_or(DomainError::ItemAbsent)
}

/// The removal of the connection `id`, read back as gone with the connections `rows` beside
/// it still there.
///
/// It is classified as `vpn delete` classifies the removal of a connection: destructive, and a
/// management change where the connection may carry kcc's own.
///
/// The removal that undoes a failed addition is sent under the addition's own write permission
/// whatever the plan's risk: what the addition made, the addition's permission takes away.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line, and the
/// topology read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn removal(router: &RouterCtx, id: &str, rows: &[Tunnel]) -> Result<ChangeOp> {
    let validated = validate(router, "interface", &json!({"name": id, "no": true}))?;
    let mut verify = vec![config_spec(vec![json!("interface"), json!(id)], 2, false)];
    verify.extend(neighbours(rows, id));
    let mut operation = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    operation.push(ValidatedCli::new(
        format!("no interface {}", cli_token::token(id)?),
        validated,
    )?);
    change::classify(router, operation).await
}

/// Plans the removal of the connection listed as `typed`.
///
/// # Errors
///
/// As [`removal`], and [`DomainError::ItemAbsent`].
// NOT cancel-safe: see [`removal`].
pub(super) async fn remove(router: &RouterCtx, typed: &str) -> Result<ChangeOp> {
    let rows = read::tunnels(router).await?;
    let row = listed(&rows, typed)?;
    removal(router, &row.id, &rows).await
}

/// Plans bringing the connection listed as `typed` up or down, read back as the line
/// present or absent.
///
/// # Errors
///
/// As [`remove`].
// NOT cancel-safe: see [`removal`].
pub(super) async fn switch(
    router: &RouterCtx,
    typed: &str,
    switch: TunnelSwitch,
) -> Result<ChangeOp> {
    let rows = read::tunnels(router).await?;
    let row = listed(&rows, typed)?;
    let (body, prefix, present) = match switch {
        TunnelSwitch::Up => (json!({}), "", true),
        TunnelSwitch::Down => (json!({"no": true}), "no ", false),
    };
    let validated = validate(router, "interface up", &body)?;
    let mut verify = vec![config_spec(
        vec![json!("interface"), json!(row.id), Value::from("up")],
        3,
        present,
    )];
    verify.extend(neighbours(&rows, &row.id));
    let mut operation = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    operation.push(ValidatedCli::new(
        format!("{prefix}interface {} up", cli_token::token(&row.id)?),
        validated,
    )?);
    // Bringing a connection down is a write, as `vpn enabled` plans it, though the catalog
    // calls `no interface .. up` destructive.
    let mut classified = change::classify(router, operation).await?;
    if classified.risk == Risk::Destructive {
        classified.risk = Risk::Write;
    }
    Ok(classified)
}
