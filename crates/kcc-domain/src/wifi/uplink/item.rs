//! The plans that act on a station the router lists: forgetting its connection and a WPS
//! exchange, each read back.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::Risk;
use serde_json::json;

use super::{
    Uplink, WpsDirection,
    plan::{line, listed, neighbours},
    read,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, planning::validate, verification,
    vpn_clients::change,
};

/// What a removal does with the description of the station.
#[derive(Clone, Debug)]
pub(super) enum Description {
    /// The description goes with the connection.
    Clear,
    /// The description is not the connection's: it stays as it is.
    Leave,
    /// The connection overwrote this description: it is put back.
    Restore(String),
}

/// The removal of the connection `row` holds, read back as gone with the stations `rows` beside
/// it still there.
///
/// `description` says what becomes of the station's description.
///
/// The removal that undoes a failed addition is sent under the addition's own write
/// permission whatever the plan's risk: what the addition made, the addition's permission
/// takes away.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses a line, and the topology
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn removal(
    router: &RouterCtx,
    (row, rows): (&Uplink, &[Uplink]),
    description: Description,
) -> Result<ChangeOp> {
    let id = row.id.as_str();
    let no = json!({"no": true});
    let word = |path: &str, tail: &str| -> Result<ValidatedCli> {
        let validated = validate(router, path, &no)?;
        Ok(ValidatedCli::new(
            format!("no interface {}{tail}", cli_token::token(id)?),
            validated,
        )?)
    };
    let mut lines = Vec::new();
    if row.up {
        lines.push(word("interface up", " up")?);
    }
    if row.ssid.is_some() {
        lines.push(word("interface ssid", " ssid")?);
    }
    if row.password_set {
        lines.push(word(
            "interface authentication wpa-psk",
            " authentication wpa-psk",
        )?);
    }
    for security in &row.security {
        let path = format!("interface encryption {}", cli_token::token(security)?);
        lines.push(word(&path, &format!(" encryption {security}"))?);
    }
    match description {
        Description::Clear if row.description.is_some() => {
            lines.push(word("interface description", " description")?);
        }
        Description::Restore(text) => lines.push(line(
            router,
            id,
            "interface description",
            &json!({"description": text}),
            &format!(" description {}", cli_token::quoted_text(&text)?),
        )?),
        Description::Clear | Description::Leave => {}
    }
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    for command in lines {
        operation.push(command);
    }
    operation.verify = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        Permission::Write,
        json!({}),
    ))?
    .verify;
    operation.verify.extend(neighbours(rows, id));
    let mut classified = change::classify(router, operation).await?;
    // Bringing a station down is a write, as the interface domain plans it, though the
    // catalog calls `no interface .. up` destructive.
    if classified.risk == Risk::Destructive {
        classified.risk = Risk::Write;
    }
    Ok(classified)
}

/// Plans forgetting the connection of the station listed as `typed`.
///
/// # Errors
///
/// As [`removal`], and [`DomainError::ItemAbsent`] when the router lists no such station or the
/// station holds no connection.
// NOT cancel-safe: see [`removal`].
pub(super) async fn forget(router: &RouterCtx, typed: &str) -> Result<ChangeOp> {
    let rows = read::uplinks(router).await?;
    let row = listed(&rows, typed)?;
    if !row.is_configured() {
        return Err(DomainError::ItemAbsent);
    }
    removal(router, (row, &rows), Description::Clear).await
}

/// Plans a WPS exchange on the station listed as `typed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such station,
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`removal`].
pub(super) async fn wps(
    router: &RouterCtx,
    typed: &str,
    direction: WpsDirection,
) -> Result<ChangeOp> {
    let rows = read::uplinks(router).await?;
    let row = listed(&rows, typed)?;
    let command = line(
        router,
        &row.id,
        "interface wps button",
        &json!({"direction": direction.word()}),
        &format!(" wps button {}", direction.word()),
    )?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(command);
    change::classify(router, operation).await
}
