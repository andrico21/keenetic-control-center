//! The two changes of a remote-access mode, in the order that never publishes an entry
//! before it is protected.
//!
//! The router runs every line of a batch whatever an earlier line did, so a mode sent as one
//! batch can end with the entry on the Internet and without its `auth`. The mode is two
//! changes instead, each read back before the next is sent.
//!
//! - Opening (the target is `security-level public`): `auth` first, `security-level public`
//!   second. A refusal of the second leaves the entry private, with the authentication it was
//!   asked to have.
//! - Closing (the target is `security-level private`): `security-level private` first,
//!   `no auth` second. A refusal of the second leaves the entry private, and the first is
//!   never put back: publishing it again would undo what was asked.
//!
//! At no point can the entry be more exposed than it was before or than the requested mode
//! makes it.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::{RawAuthorization, Risk};
use serde_json::json;

use super::{AccessMode, Listed, Wire, line_check, read};
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token};

/// How many other entries the read-back of a change keeps an eye on: each configuration
/// check downloads the whole running configuration.
const NEIGHBOURS: usize = 4;

/// One of the two settings of an entry.
#[derive(Clone, Copy)]
enum Part {
    /// `auth`.
    Auth,
    /// `security-level`.
    Level,
}

/// A mode of one entry: what it was, the two changes that make it, and the change that
/// undoes the first.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the access mode; its application and its compensation beside it read it"
)]
pub(super) struct AccessPlan {
    /// The entry's name, as the router lists it.
    pub(super) name: String,
    /// What the entry holds before the change.
    pub(super) before: Wire,
    /// What it holds once the first change is applied.
    pub(super) middle: Wire,
    /// What it holds once both are.
    pub(super) target: Wire,
    /// The change that protects an entry before it is published, or closes it first.
    pub(super) first: CliChangeRequest,
    /// The other change, when the first does not do it all.
    pub(super) second: Option<CliChangeRequest>,
    /// The change that puts the first back: only an opening has one.
    ///
    /// Only an opening can fail with the entry still private. It reads back its own line only:
    /// a neighbour that made the first change fail is that failure's to report.
    pub(super) restore: Option<CliChangeRequest>,
    /// The plan as one operation, for the class and the permission.
    pub(super) operation: ChangeOp,
}

impl AccessPlan {
    /// Reads the entries and plans the change of the entry `name` to `mode`.
    ///
    /// A line that sets what the entry already holds is not sent: the router's answer to a
    /// `no auth` on an entry without one is not captured, and a refusal of such a line would
    /// stop the change before the line that matters. When nothing differs, the level line is
    /// sent once, as an idempotent write.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidCliToken`] when the name is not one safe CLI word,
    /// [`DomainError::ItemAbsent`] when the router lists no such entry,
    /// [`DomainError::Validation`] when the catalog refuses a line, and the read's error.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only; cancellation changes nothing on the router.
    pub(super) async fn read(router: &RouterCtx, typed: &str, mode: AccessMode) -> Result<Self> {
        cli_token::validate(typed)?;
        let entries = read::entries(router).await?;
        let Listed {
            entry,
            wire: before,
        } = entries
            .iter()
            .find(|listed| listed.entry.name == typed)
            .ok_or(DomainError::ItemAbsent)?;
        let name = entry.name.as_str();
        let target = mode.wire();
        let level = |public: bool| {
            format!(
                "ip http proxy {name} security-level {}",
                if public { "public" } else { "private" }
            )
        };
        let auth = |set: bool| format!("{}ip http proxy {name} auth", if set { "" } else { "no " });
        let opening = target.public;
        let order = if opening {
            [Part::Auth, Part::Level]
        } else {
            [Part::Level, Part::Auth]
        };
        let mut state = *before;
        let mut steps: Vec<(String, Wire)> = Vec::new();
        for part in order {
            match part {
                Part::Auth if state.auth != target.auth => {
                    state.auth = target.auth;
                    steps.push((auth(target.auth), state));
                }
                Part::Level if state.public != target.public => {
                    state.public = target.public;
                    steps.push((level(target.public), state));
                }
                Part::Auth | Part::Level => {}
            }
        }
        if steps.is_empty() {
            steps.push((level(target.public), state));
        }
        let neighbours = neighbour_checks(&entries, name);
        let checks = |lines: &[&String]| {
            lines
                .iter()
                .map(|line| own_check(line))
                .chain(neighbours.iter().cloned())
                .collect::<Vec<_>>()
        };
        let lines: Vec<&String> = steps.iter().map(|(line, _after)| line).collect();
        let mut operation = ChangeOp::new(
            Vec::new(),
            checks(&lines),
            Risk::Management,
            Permission::Write,
            false,
        );
        for line in &lines {
            operation.push(command(router, line)?);
        }
        let ((first, middle), second) = match steps.as_slice() {
            [only] => (only, None),
            [first, second] => (first, Some(second)),
            _ => return Err(DomainError::InvalidResponse),
        };
        let restore = if second.is_some() && opening {
            let line = auth(before.auth);
            Some(request(router, &line, vec![own_check(&line)])?)
        } else {
            None
        };
        Ok(Self {
            name: name.to_owned(),
            before: *before,
            middle: *middle,
            target,
            first: request(router, first, checks(&[first]))?,
            second: second
                .map(|(line, _after)| request(router, line, checks(&lines)))
                .transpose()?,
            restore,
            operation,
        })
    }
}

/// The validated line `text`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses it.
pub(super) fn command(router: &RouterCtx, text: &str) -> Result<ValidatedCli> {
    let validated = router
        .catalog
        .validate_cli(text, RawAuthorization::default())
        .map_err(|issues| DomainError::Validation { issues })?;
    Ok(ValidatedCli::new(text.to_owned(), validated)?)
}

/// One change of the line `text`, read back as `verify`.
///
/// # Errors
///
/// As [`command`].
pub(super) fn request(
    router: &RouterCtx,
    text: &str,
    verify: Vec<VerificationSpec>,
) -> Result<CliChangeRequest> {
    Ok(CliChangeRequest::new(
        vec![command(router, text)?],
        verify,
        Permission::Write,
        json!({"operation": "keendns"}),
    ))
}

/// The read-back of the line `text`: the running configuration holds it, or, for a `no` line,
/// lacks the line it removes.
pub(super) fn own_check(text: &str) -> VerificationSpec {
    line_check(
        text.strip_prefix("no ").unwrap_or(text),
        !text.starts_with("no "),
    )
}

/// The read-back that the first few entries other than `name` still hold the lines they held.
///
/// A public entry keeps its `security-level public` and its `auth` as it was, a private one
/// its entry line and no `security-level public`.
///
/// A neighbour named by more than one word is left out: its lines could not be matched.
pub(super) fn neighbour_checks(entries: &[Listed], name: &str) -> Vec<VerificationSpec> {
    entries
        .iter()
        .filter(|listed| listed.entry.name != name)
        .filter(|listed| cli_token::validate(&listed.entry.name).is_ok())
        .take(NEIGHBOURS)
        .flat_map(|listed| {
            let other = &listed.entry.name;
            let published = format!("ip http proxy {other} security-level public");
            if listed.wire.public {
                [
                    line_check(&published, true),
                    line_check(&format!("ip http proxy {other} auth"), listed.wire.auth),
                ]
            } else {
                [
                    line_check(&format!("ip http proxy {other}"), true),
                    line_check(&published, false),
                ]
            }
        })
        .collect()
}
