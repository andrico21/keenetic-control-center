//! The published entries of KeenDNS.
//!
//! Adding one, changing its destination and options, removing it and changing its remote-access
//! mode. An addition and a mode are two changes, and what is left when one fails is said.

use kcc_app::workflow::WorkflowError;
use kcc_domain::keendns::{
    self,
    access::{
        self, AccessMode,
        apply::{AccessError, apply_access},
        entry::{
            EntrySpec, UpstreamProtocol, UpstreamTarget,
            apply::{EntryAddError, apply_entry_add},
        },
        options::{EntryOptions, plan_entry_options},
    },
};
use serde_json::Value;

use super::common::{Opened, applied, apply, apply_cli, needed, text};
use crate::{
    KccMcp, McpFailure,
    support::errors::{map_domain, map_workflow},
};

/// The failure of an access change of the entry `name`: the error that stopped it, and what it
/// left on the router.
fn access_failure(name: &str, error: AccessError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Sets the mode of the entry `name`: the plan decides the permission and the confirmation, and
/// the change protects the entry before it publishes it.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal, or the failure with what it left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// restoring change never runs.
pub(super) async fn set(
    server: &KccMcp,
    opened: &Opened,
    (name, mode, confirm): (&str, AccessMode, bool),
) -> Result<Value, McpFailure> {
    let operation = access::plan_access(&opened.2, name, mode)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            apply_access(changes, &opened.2, name, mode)
                .await
                .map_err(|error| access_failure(name, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// The upstream the arguments name: the protocol (in any letter case), the host and the port;
/// none when none of them is given.
///
/// # Errors
///
/// Returns `InvalidArguments` for some but not all of them, or for an unknown protocol.
fn upstream(
    (word, host, port): (Option<&str>, Option<&str>, Option<u16>),
) -> Result<Option<UpstreamTarget>, McpFailure> {
    if word.is_none() && host.is_none() && port.is_none() {
        return Ok(None);
    }
    let protocol = UpstreamProtocol::from_word(text(word)?).ok_or(McpFailure::InvalidArguments)?;
    Ok(Some(UpstreamTarget::new(
        protocol,
        text(host)?.to_owned(),
        needed(port)?,
    )))
}

/// The failure of the addition of the entry `name`: the error that stopped it, and what it
/// left on the router.
fn entry_failure(name: &str, error: EntryAddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Adds the entry `spec` describes: the plan decides the permission and the confirmation, and
/// the change builds the entry before it publishes it.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal, or the failure with what it left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn add(
    server: &KccMcp,
    opened: &Opened,
    (spec, confirm): (&EntrySpec, bool),
) -> Result<Value, McpFailure> {
    let operation = access::entry::plan_entry_add(&opened.2, spec)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            apply_entry_add(changes, &opened.2, spec)
                .await
                .map_err(|error| entry_failure(&spec.name, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// The operations on a published entry.
pub(super) const OPS: [&str; 4] = ["proxy_access", "proxy_add", "proxy_remove", "proxy_options"];

/// What a published-entry operation takes of the tool's arguments.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the tool's input struct fills it in the module beside"
)]
pub(super) struct EntryArgs<'args> {
    /// The entry's name.
    pub(super) name: Option<&'args str>,
    /// The protocol of the upstream, or the mode's word of `proxy_access`.
    pub(super) value: Option<&'args str>,
    /// The host and the port of the upstream.
    pub(super) upstream: (Option<&'args str>, Option<u16>),
    /// Whether HTTP is redirected to HTTPS, and whether the entry is published under the
    /// KeenDNS domain.
    pub(super) flags: (Option<bool>, Option<bool>),
    /// Who may reach the entry from the Internet: a mode's word.
    pub(super) access: Option<&'args str>,
    /// The flag of the enable operations: no published-entry operation takes it.
    pub(super) enabled: Option<bool>,
    /// Whether the caller confirmed a management change.
    pub(super) confirm: bool,
}

impl EntryArgs<'_> {
    /// Refuses an argument the operation `op` does not take: a call that names one would be
    /// answered as done while the argument changed nothing.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArguments` naming no member, as every refused argument does.
    fn refuse_foreign(&self, op: &str) -> Result<(), McpFailure> {
        let (value, target, flags) = (
            self.value.is_some(),
            self.upstream.0.is_some() || self.upstream.1.is_some(),
            self.flags.0.is_some() || self.flags.1.is_some(),
        );
        let access = self.access.is_some();
        let foreign = self.enabled.is_some()
            || match op {
                "proxy_access" => target || flags || access,
                "proxy_add" => false,
                "proxy_remove" => value || target || flags || access,
                _ => access,
            };
        if foreign {
            Err(McpFailure::InvalidArguments)
        } else {
            Ok(())
        }
    }
}

/// Runs the published-entry operation `op`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal, or the failure with what it left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// restoring or removing change never runs.
pub(super) async fn run(
    server: &KccMcp,
    opened: &Opened,
    op: &str,
    args: EntryArgs<'_>,
) -> Result<Value, McpFailure> {
    args.refuse_foreign(op)?;
    let EntryArgs {
        name: typed,
        value,
        upstream: (host, port),
        flags: (ssl_redirect, ndns_domain),
        access: word,
        enabled: _,
        confirm,
    } = args;
    let target = (value, host, port);
    let name = text(typed)?;
    let mode = word.map(|mode| AccessMode::from_name(mode).ok_or(McpFailure::InvalidArguments));
    let planned = match op {
        "proxy_access" => {
            let chosen = AccessMode::from_name(text(value)?).ok_or(McpFailure::InvalidArguments)?;
            return set(server, opened, (name, chosen, confirm)).await;
        }
        "proxy_add" => {
            let mut spec = EntrySpec::new(
                name.to_owned(),
                upstream(target)?.ok_or(McpFailure::InvalidArguments)?,
            );
            spec.ssl_redirect = ssl_redirect.unwrap_or_default();
            spec.ndns_domain = ndns_domain.unwrap_or_default();
            spec.mode = mode.transpose()?.unwrap_or(AccessMode::None);
            return add(server, opened, (&spec, confirm)).await;
        }
        "proxy_remove" => access::plan_entry_removal(&opened.2, name).await,
        _ => {
            let mut wanted = EntryOptions::new();
            wanted.upstream = upstream(target)?;
            wanted.ssl_redirect = ssl_redirect;
            wanted.ndns_domain = ndns_domain;
            plan_entry_options(&opened.2, name, &wanted).await
        }
    };
    apply_cli(server, opened, (planned, confirm, keendns::change_request)).await
}
