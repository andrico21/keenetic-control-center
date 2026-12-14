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
    workflow::{CliChangeRequest, PresencePredicate, VerificationSpec},
};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::json;

use super::{
    Tunnel,
    item::neighbours,
    lines::{lines, plain},
    read,
    spec::TunnelSpec,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, interfaces, verification};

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

/// The credential of a build's read-back in place of its replacement, so a later change
/// reads back that the credential is still there.
fn still_held(check: &VerificationSpec) -> VerificationSpec {
    if check.predicate != Some(PresencePredicate::ConfigSecretReplaced) {
        return check.clone();
    }
    let mut stored = VerificationSpec::presence(
        check.path.clone(),
        check.field.clone(),
        PresencePredicate::ConfigSecret,
    );
    stored.expected = check.expected.clone();
    stored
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
    let listed = interfaces::read_interfaces(router).await?;
    if listed.keys().any(|name| same_name(name, &spec.id)) {
        return Err(DomainError::ItemExists);
    }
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
    let (plain_lines, secrets): (Vec<_>, Vec<_>) = all
        .iter()
        .cloned()
        .partition(|(_, prefix)| prefix.is_none());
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
        enabling.verify.extend(verify.iter().map(still_held));
        Some(enabling)
    } else {
        None
    };
    let mut building = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    for (command, _) in all {
        building.push(command);
    }
    Ok(Planned {
        build: building,
        enable,
    })
}

/// Plans the addition as one operation: the lines of the build and of the enabling.
///
/// A connection that does not exist yet carries nothing kcc is connected through, so the
/// addition is a write; the one line that can overlap a segment, an address of the tunnel's own
/// interface, makes it a management change, since the router cannot tell which segment kcc
/// reaches it through once two interfaces share a network.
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
    Ok(whole)
}
