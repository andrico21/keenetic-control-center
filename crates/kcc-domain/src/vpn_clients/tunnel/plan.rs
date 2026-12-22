//! The plan of adding a connection: the lines that build it, the one that brings it up, and
//! the read-backs of each.
//!
//! The router runs every line of a batch whatever an earlier line did, so a connection sent
//! as one batch can end up with its secret refused. The lines that build the connection
//! therefore go as one change, built down and read back; bringing it up is a second change,
//! read back against everything the build set.

use core::net::Ipv4Addr;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, VerificationSpec},
};
use kcc_catalog::{Risk, ValidationIssue};
use secrecy::ExposeSecret as _;
use serde_json::json;

use super::{
    Tunnel, import_url,
    item::neighbours,
    lines::{lines, plain},
    read,
    spec::{TunnelField, TunnelSpec},
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, interfaces,
    verification::{self, config_spec},
    vpn_clients::change,
};

/// What an addition sends: the build, and the enabling when it asks for one.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the addition; its executor beside it reads the changes"
)]
pub(super) struct Planned {
    /// The lines that build the connection, down.
    pub(super) build: ChangeOp,
    /// The line that brings it up, read back against everything the build set.
    pub(super) enable: Option<ChangeOp>,
    /// Whether the build imports over a connection the router already has: nothing of it is
    /// kcc's to remove again.
    pub(super) overwrites: bool,
}

/// The finding that names `field`.
fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// Whether two interface names are the same to a router that folds letter case and leading
/// zeros: a clash would overwrite the interface.
fn same_name(left: &str, right: &str) -> bool {
    folded(left) == folded(right)
}

/// `name` in lower case with the leading zeros of every run of digits dropped.
fn folded(name: &str) -> String {
    let mut text = String::with_capacity(name.len());
    let mut after_digit = false;
    let mut chars = name.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '0' && !after_digit && chars.peek().is_some_and(char::is_ascii_digit) {
            continue;
        }
        after_digit = character.is_ascii_digit();
        text.push(character.to_ascii_lowercase());
    }
    text
}

/// Whether the import `spec` asks for goes over a connection the router already lists.
///
/// An import makes the interface of its name from the profile and replaces what is there, so
/// it may go over a connection of the same kind spelled exactly as the router spells it, and no
/// other: a name that differs in letter case or leading zeros, or a connection of another kind,
/// would be replaced under a verdict meant for something else.
///
/// # Errors
///
/// Returns [`DomainError::ItemExists`] when the router lists an interface of the name that the
/// import may not replace.
fn goes_over(spec: &TunnelSpec, listed: &[&String], rows: &[Tunnel]) -> Result<bool> {
    let clashes = listed.iter().any(|name| same_name(name, &spec.id));
    if !clashes {
        return Ok(false);
    }
    let same_kind = rows
        .iter()
        .any(|row| row.id == spec.id && row.kind == spec.kind);
    let others = listed
        .iter()
        .any(|name| same_name(name, &spec.id) && **name != spec.id);
    if spec.kind.imports() && same_kind && !others {
        Ok(true)
    } else {
        Err(DomainError::ItemExists)
    }
}

/// The request of `operation`, one step of adding the connection `id`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
pub(super) fn request(operation: &ChangeOp, step: &str, id: &str) -> Result<CliChangeRequest> {
    verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "tunnel add", "step": step, "name": id}),
    ))
}

/// Plans the addition of `spec` against the connections `rows` the router has.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a field breaks a rule, the catalog lacks a
/// command or refuses a value, or the interface a connection goes through or from is not one
/// the router lists; [`DomainError::ItemExists`] when the name clashes with an interface of
/// the router; and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn build(
    router: &RouterCtx,
    spec: &TunnelSpec,
    rows: &[Tunnel],
) -> Result<Planned> {
    spec.checked()?;
    if spec.kind.imports()
        && router
            .client
            .router_url()
            .host()
            .is_some_and(|host| import_url::names_the_router(spec.peer.expose_secret(), &host))
    {
        return Err(invalid(TunnelField::Url.name()));
    }
    let listed = interfaces::read_interfaces(router).await?;
    let names = listed.keys().collect::<Vec<_>>();
    let overwrites = goes_over(spec, &names, rows)?;
    let through = spec.via.iter().map(|via| (via, "via")).chain(
        spec.source
            .iter()
            .filter(|source| source.parse::<Ipv4Addr>().is_err())
            .map(|source| (source, "source")),
    );
    for (name, field) in through {
        if !listed.contains_key(name) {
            return Err(invalid(field));
        }
    }
    let all = lines(router, spec)?;
    let (secrets, plain_lines): (Vec<_>, Vec<_>) = all
        .iter()
        .cloned()
        .partition(|(command, _)| command.validated().has_secrets());
    let mut verify = verification::complete(CliChangeRequest::new(
        plain_lines
            .into_iter()
            .map(|(command, _)| command)
            .collect(),
        Vec::new(),
        Permission::Write,
        json!({}),
    ))?
    .verify;
    verify.extend(
        secrets
            .into_iter()
            .filter_map(|(_, prefix)| prefix)
            .map(VerificationSpec::replaced),
    );
    if spec.kind.imports() {
        // The action leaves no line of its own to read back: the interface it makes is read as
        // listed and, when it is new, as down.
        verify.push(config_spec(
            vec![json!("interface"), json!(spec.id)],
            2,
            true,
        ));
    }
    verify.extend(neighbours(rows, &spec.id));
    let enable = if spec.enabled {
        let mut enabling = ChangeOp::new(
            Vec::new(),
            Vec::new(),
            Risk::Write,
            Permission::Write,
            false,
        );
        enabling.push(plain(router, &spec.id, "interface up", &json!({}), " up")?);
        let up = verification::complete(CliChangeRequest::new(
            enabling.commands.clone(),
            Vec::new(),
            Permission::Write,
            json!({}),
        ))?;
        enabling.verify = up.verify;
        enabling
            .verify
            .extend(verify.iter().map(verification::still_held));
        Some(enabling)
    } else {
        None
    };
    if spec.kind.imports() && !overwrites {
        // Down is read back for the build only: the enabling that follows brings it up.
        let up = vec![json!("interface"), json!(spec.id), json!("up")];
        verify.push(config_spec(up, 3, false));
    }
    let mut building = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    for (command, _) in all {
        building.push(command);
    }
    Ok(Planned {
        build: building,
        enable,
        overwrites,
    })
}

/// Plans the addition as one operation: the lines of the build and of the enabling.
///
/// A connection that does not exist yet carries nothing kcc is connected through, so the
/// addition is a write; the one line that can overlap a segment, an address of the tunnel's own
/// interface, makes it a management change, since the router cannot tell which segment kcc
/// reaches it through once two interfaces share a network. An import over a connection the
/// router already has replaces its keys and peers: it is destructive, and a management change
/// where the connection may carry kcc's own.
///
/// # Errors
///
/// As [`build`].
// NOT cancel-safe: see [`build`].
pub(super) async fn whole(router: &RouterCtx, spec: &TunnelSpec) -> Result<ChangeOp> {
    let rows = read::tunnels(router).await?;
    let planned = build(router, spec, &rows).await?;
    let risk = if spec.address.is_some() {
        Risk::Management
    } else {
        Risk::Write
    };
    let mut whole = ChangeOp::new(
        Vec::new(),
        planned.build.verify.clone(),
        risk,
        Permission::Write,
        false,
    );
    for command in planned.build.commands {
        whole.push(command);
    }
    if let Some(enabling) = planned.enable {
        for command in enabling.commands {
            whole.push(command);
        }
        whole.verify.extend(enabling.verify);
    }
    if !planned.overwrites {
        return Ok(whole);
    }
    let classified = change::classify(router, whole).await?;
    let floored = if classified.risk == Risk::Write {
        Risk::Destructive
    } else {
        classified.risk
    };
    Ok(ChangeOp {
        risk: floored,
        ..classified
    })
}
