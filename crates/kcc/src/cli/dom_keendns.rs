//! KeenDNS remote-access and transfer-code commands.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{
        self, AccessMode,
        apply::{AccessError, apply_access},
        entry::{
            EntrySpec, UpstreamProtocol, UpstreamTarget,
            apply::{EntryAddError, apply_entry_add},
        },
        options::EntryOptions,
    },
    transfer,
};
use kcc_i18n::keys;
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};

use super::{
    args_dom_keendns::{AccessChoice, KeenDnsAccessCommand, UpstreamChoice},
    args_domains::Toggle,
    change::{Gate, applied, run_headlined},
    context::Ctx,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The failure of an access change of the entry `name`: the error that stopped it, under its
/// exit code, and what it left on the router.
fn access_failure(name: &str, error: AccessError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The failure of the addition of the entry `name`: the error that stopped it, under its exit
/// code, and what it left on the router.
fn entry_failure(name: &str, error: EntryAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The upstream of `protocol`, `host` and `port`.
const fn target_of(protocol: UpstreamChoice, host: String, port: u16) -> UpstreamTarget {
    let word = match protocol {
        UpstreamChoice::Http => UpstreamProtocol::Http,
        UpstreamChoice::Https => UpstreamProtocol::Https,
        UpstreamChoice::Connect => UpstreamProtocol::Connect,
    };
    UpstreamTarget::new(word, host, port)
}

/// The access mode a choice names.
const fn mode(choice: AccessChoice) -> AccessMode {
    match choice {
        AccessChoice::None => AccessMode::None,
        AccessChoice::Unrestricted => AccessMode::Unrestricted,
        AccessChoice::Password => AccessMode::PasswordProtected,
    }
}

/// The permissions a remote-access command needs.
///
/// The transfer code is a write that shows a credential, so it needs both, and it asks first
/// (`--yes`): what `ndns get-update` does beyond issuing a code has not been seen on a router.
pub(crate) const fn permissions(command: &KeenDnsAccessCommand) -> &'static [Permission] {
    match command {
        KeenDnsAccessCommand::Access => &[Permission::Read],
        KeenDnsAccessCommand::SetAccess { name: _, mode: _ }
        | KeenDnsAccessCommand::AddProxy {
            name: _,
            upstream: _,
            ssl_redirect: _,
            ndns_domain: _,
            access: _,
        }
        | KeenDnsAccessCommand::SetProxy {
            name: _,
            protocol: _,
            host: _,
            port: _,
            ssl_redirect: _,
            ndns_domain: _,
        }
        | KeenDnsAccessCommand::RemoveProxy { name: _ } => &[Permission::Write],
        KeenDnsAccessCommand::TransferCode => &[Permission::Write, Permission::RevealSecrets],
    }
}

/// Runs a remote-access command in `session`, opened with [`permissions`].
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn run(
    ctx: &Ctx,
    session: &Session<'_>,
    command: KeenDnsAccessCommand,
) -> Outcome {
    let router = session.router();
    let operation = match command {
        KeenDnsAccessCommand::Access => {
            return session.show(&access::read_access(router).await?);
        }
        KeenDnsAccessCommand::SetAccess { name, mode: choice } => {
            let wanted = mode(choice);
            let operation = access::plan_access(router, &name, wanted).await?;
            return session
                .change(Gate::of(&operation), async |changes, context| {
                    let result = apply_access(changes, context, &name, wanted)
                        .await
                        .map_err(|error| access_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        KeenDnsAccessCommand::AddProxy {
            name,
            upstream,
            ssl_redirect,
            ndns_domain,
            access: choice,
        } => {
            let mut spec = EntrySpec::new(
                name.clone(),
                target_of(upstream.protocol, upstream.host, upstream.port),
            );
            spec.ssl_redirect = ssl_redirect;
            spec.ndns_domain = ndns_domain;
            spec.mode = mode(choice);
            let operation = access::entry::plan_entry_add(router, &spec).await?;
            return session
                .change(Gate::of(&operation), async |changes, context| {
                    let result = apply_entry_add(changes, context, &spec)
                        .await
                        .map_err(|error| entry_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        KeenDnsAccessCommand::SetProxy {
            name,
            protocol,
            host,
            port,
            ssl_redirect,
            ndns_domain,
        } => {
            let mut wanted = EntryOptions::new();
            wanted.upstream = match (protocol, host, port) {
                (Some(chosen), Some(address), Some(number)) => {
                    Some(target_of(chosen, address, number))
                }
                _ => None,
            };
            wanted.ssl_redirect = ssl_redirect.map(Toggle::enabled);
            wanted.ndns_domain = ndns_domain.map(Toggle::enabled);
            access::options::plan_entry_options(router, &name, &wanted).await?
        }
        KeenDnsAccessCommand::RemoveProxy { name } => {
            access::plan_entry_removal(router, &name).await?
        }
        KeenDnsAccessCommand::TransferCode => {
            let gate = Gate::new(Risk::Write, Permission::Write, true);
            let (document, headline) = run_headlined(
                ctx,
                session.services(),
                session.target(),
                gate,
                async |changes, context| {
                    let issued = transfer::issue_transfer_code(changes, context).await?;
                    Ok(json!({"transfer_code": issued.secret().expose_secret()}))
                },
            )
            .await?;
            let out = ctx.out();
            let shown = document
                .get("transfer_code")
                .and_then(Value::as_str)
                .map_or_else(String::new, |code| {
                    out.tr(keys::CLI_KEENDNS_TRANSFER_CODE, &[("value", code)])
                });
            return out.emit(&document, &format!("{}\n{shown}", out.tr(headline, &[])));
        }
    };
    session
        .cli(&operation, keendns::change_request(&operation)?)
        .await
}
