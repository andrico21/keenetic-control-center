//! Changing the upstream and the options of a published entry.
//!
//! None of the lines publishes an entry, so they go as one change: each is read back as the
//! line under the entry's own name, the entry's path is the one the router lists, and the other
//! entries must keep their lines. Only what differs from what the router holds is sent: a line
//! that sets what the entry already holds would be read back as true before the change.

use kcc_app::permissions::Permission;
use kcc_catalog::{RawAuthorization, Risk, ValidationIssue};
use serde_json::json;

use super::{
    entry::UpstreamTarget,
    plan::{command, neighbour_checks, own_check},
    read,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, keendns::verification};

/// What to change on an entry; a member left out is left as it is.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct EntryOptions {
    /// Where the entry forwards to.
    pub upstream: Option<UpstreamTarget>,
    /// Whether HTTP is redirected to HTTPS.
    pub ssl_redirect: Option<bool>,
    /// Whether the entry is published under the booked KeenDNS domain.
    pub ndns_domain: Option<bool>,
}

impl EntryOptions {
    /// Options that change nothing.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            upstream: None,
            ssl_redirect: None,
            ndns_domain: None,
        }
    }
}

/// Plans the change of the entry `typed` to `wanted`.
///
/// The entry must be listed under exactly that spelling, because a line for an unlisted name
/// would create a new one; the lines use the listed row's own name.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a word that is not one plain token,
/// [`DomainError::ItemAbsent`] when the router lists no such entry,
/// [`DomainError::Validation`] when the catalog refuses a line, port 0, or nothing differs
/// from what the entry holds, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the planner is named after the entry it changes, like the planners of the other domain modules"
)]
pub async fn plan_entry_options(
    router: &RouterCtx,
    typed: &str,
    wanted: &EntryOptions,
) -> Result<ChangeOp> {
    cli_token::validate(typed)?;
    if let Some(upstream) = &wanted.upstream {
        cli_token::validate(&upstream.host)?;
        if upstream.port == 0 {
            return Err(refused("port"));
        }
    }
    let entries = read::entries(router).await?;
    let held = entries
        .iter()
        .find(|listed| listed.entry.name == typed)
        .ok_or(DomainError::ItemAbsent)?;
    let name = held.entry.name.as_str();
    let prefix = format!("ip http proxy {name}");
    let mut lines = Vec::new();
    let mut verify = Vec::new();
    if let Some(upstream) = &wanted.upstream
        && !held
            .entry
            .upstream
            .as_ref()
            .is_some_and(|now| upstream.is_exactly(now))
    {
        let line = upstream.line(name);
        let checked = router
            .catalog
            .validate_cli(&line, RawAuthorization::default())
            .map_err(|issues| DomainError::Validation { issues })?;
        if checked.path != "ip http proxy upstream" {
            return Err(DomainError::InvalidCliToken);
        }
        lines.push(line);
        verify.push(verification::upstream(
            name,
            json!({
                "proto": upstream.protocol.word(),
                "upstream": upstream.host,
                "port": upstream.port.to_string(),
            }),
        ));
    }
    for (flag, now, word) in [
        (wanted.ssl_redirect, held.entry.ssl_redirect, "ssl redirect"),
        (wanted.ndns_domain, held.entry.ndns_domain, "domain ndns"),
    ] {
        if let Some(set) = flag.filter(|set| *set != now) {
            let line = format!("{}{prefix} {word}", if set { "" } else { "no " });
            verify.push(own_check(&line));
            lines.push(line);
        }
    }
    if lines.is_empty() {
        return Err(refused("options"));
    }
    verify.extend(neighbour_checks(&entries, name));
    let mut operation = ChangeOp::new(
        Vec::new(),
        verify,
        Risk::Management,
        Permission::Write,
        false,
    );
    for line in &lines {
        operation.push(command(router, line)?);
    }
    Ok(operation)
}

/// The refusal of the member `field` before anything is sent.
fn refused(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}
