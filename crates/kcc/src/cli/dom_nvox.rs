//! `nvox` commands: the telephony configuration, options, SIP lines and the call history.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_domain::{
    ChangeOp, DomainError,
    nvox::{
        self,
        call_filter::{EntryChange, FilterList, Number},
        rows::Page,
        setting::Change,
        sip_add::{LineAddError, LineSpec},
        spec,
    },
};

use super::{
    args_dom_nvox::{FilterArguments, LineArguments, NvoxCommand},
    change::{Gate, applied},
    context::Ctx,
    dom_net::new_secret,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The permission `command` needs: reads for the displays, `Write` for every change and
/// `Destructive` for the clear of the call history.
const fn permission(command: &NvoxCommand) -> Permission {
    match command {
        NvoxCommand::Show
        | NvoxCommand::Status
        | NvoxCommand::Filters
        | NvoxCommand::Options
        | NvoxCommand::Calls {
            offset: _,
            limit: _,
        }
        | NvoxCommand::Contacts {
            offset: _,
            limit: _,
        } => Permission::Read,
        NvoxCommand::Set {
            key: _,
            item: _,
            values: _,
        }
        | NvoxCommand::Reset { key: _, item: _ }
        | NvoxCommand::FilterAdd(_)
        | NvoxCommand::FilterRemove(_)
        | NvoxCommand::FilterEdit {
            list: _,
            line: _,
            from: _,
            to: _,
        }
        | NvoxCommand::LineAdd(_)
        | NvoxCommand::LineRemove { id: _ } => Permission::Write,
        NvoxCommand::ClearHistory => Permission::Destructive,
    }
}

/// The failure of a line addition: the error that stopped it, under its exit code, and what it
/// left on the router.
fn add_failure(id: &str, error: LineAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", id)]),
        None => failure,
    }
}

/// The change an option command asks for: a credential is read from the terminal, a file or the
/// environment, any other value is taken from the arguments.
///
/// # Errors
///
/// Returns the command's failure with its exit code: an unknown option, values given for a
/// credential, or the credential's read.
fn change(ctx: &Ctx, key: &str, values: Vec<String>) -> Outcome<Change> {
    let option = spec::find(key).ok_or(DomainError::InvalidResponse)?;
    if option.is_secret() {
        if !values.is_empty() {
            return Err(DomainError::InvalidResponse.into());
        }
        return Ok(Change::SetSecret(new_secret(ctx, key)?));
    }
    Ok(Change::Set(values))
}

/// The list a filter command names.
///
/// # Errors
///
/// Returns the failure of a word that is neither `blacklist` nor `whitelist`.
fn list_of(word: &str) -> Outcome<FilterList> {
    FilterList::from_word(word).ok_or_else(|| DomainError::InvalidResponse.into())
}

/// The plan of a filter command: the list, the line and the change of one number.
///
/// # Errors
///
/// Returns the failure of an unknown list, a number outside the grammar or the planner.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn filter_plan(
    router: &kcc_domain::RouterCtx,
    (list, line): (&str, &str),
    change: impl FnOnce() -> kcc_domain::Result<EntryChange>,
) -> Outcome<ChangeOp> {
    Ok(nvox::plan_filter_entry(router, line, list_of(list)?, &change()?).await?)
}

/// The line the arguments of `nvox line-add` describe, its password read like a credential.
///
/// # Errors
///
/// Returns the password read's failure.
fn line_spec(ctx: &Ctx, arguments: LineArguments) -> Outcome<LineSpec> {
    let mut line = LineSpec::new(
        arguments.id.clone(),
        arguments.login,
        new_secret(ctx, &arguments.id)?,
        arguments.domain,
    );
    line.name = arguments.name;
    line.proxy = arguments.proxy;
    line.transport = arguments.transport;
    line.enabled = arguments.enable;
    Ok(line)
}

/// Runs an `nvox` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation; a line addition dropped between its
// changes leaves the line it built.
pub(crate) async fn nvox(ctx: &Ctx, command: NvoxCommand) -> Outcome {
    let session = Session::open(ctx, permission(&command)).await?;
    let router = session.router();
    let operation: ChangeOp = match command {
        NvoxCommand::Show => return session.show(&nvox::read_configuration(router).await?),
        NvoxCommand::Status => return session.show(&nvox::read_live(router).await?),
        NvoxCommand::Options => {
            let listed: Vec<_> = spec::all()
                .filter(|option| option.offered(&router.catalog))
                .map(|option| option.view(&router.catalog))
                .collect();
            return session.show(&listed);
        }
        NvoxCommand::Calls { offset, limit } => {
            return session.show(&nvox::read_calls(router, Page::new(offset, limit)).await?);
        }
        NvoxCommand::Contacts { offset, limit } => {
            return session.show(&nvox::read_contacts(router, Page::new(offset, limit)).await?);
        }
        NvoxCommand::Set { key, item, values } => {
            let chosen = change(ctx, &key, values)?;
            nvox::plan_option(router, &key, item.as_deref(), &chosen).await?
        }
        NvoxCommand::Reset { key, item } => {
            nvox::plan_option(router, &key, item.as_deref(), &Change::Reset).await?
        }
        NvoxCommand::LineAdd(arguments) => {
            let line = line_spec(ctx, arguments)?;
            let planned = nvox::plan_line_add(router, &line).await?;
            return session
                .change(Gate::of(&planned), async |changes, context| {
                    let result = nvox::apply_line_add(changes, context, &line)
                        .await
                        .map_err(|error| add_failure(&line.id, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        NvoxCommand::LineRemove { id } => nvox::plan_line_remove(router, &id).await?,
        NvoxCommand::ClearHistory => nvox::plan_history_clear(router)?,
        NvoxCommand::Filters => return session.show(&nvox::read_call_filters(router).await?),
        NvoxCommand::FilterAdd(FilterArguments { list, line, number }) => {
            filter_plan(router, (&list, &line), || {
                Ok(EntryChange::Add(Number::parse(&number)?))
            })
            .await?
        }
        NvoxCommand::FilterRemove(FilterArguments { list, line, number }) => {
            filter_plan(router, (&list, &line), || {
                Ok(EntryChange::Remove(Number::parse(&number)?))
            })
            .await?
        }
        NvoxCommand::FilterEdit {
            list,
            line,
            from,
            to,
        } => {
            filter_plan(router, (&list, &line), || {
                Ok(EntryChange::Replace {
                    from: Number::parse(&from)?,
                    to: Number::parse(&to)?,
                })
            })
            .await?
        }
    };
    session
        .change(Gate::of(&operation), async |changes, _context| {
            Ok(applied(nvox::apply(changes, &operation).await?.unsaved))
        })
        .await
}
