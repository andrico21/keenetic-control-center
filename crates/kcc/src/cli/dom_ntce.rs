//! `ntce` commands: `IntelliQoS`, the traffic monitor and the application filter. The profile
//! commands live in `dom_ntce_profile`.

use kcc_app::permissions::Permission;
use kcc_domain::{
    ChangeOp, DomainError,
    ntce::{
        self,
        browse::{Page, Table},
        upstream::{Direction, Rate},
    },
};

use super::{
    args_dom_ntce::{
        AnalyserChoice, AssignCommand, DirectionChoice, NtceCommand, ProfileCommand, TableChoice,
    },
    change::{Gate, applied},
    context::Ctx,
    dom_clients::typed_mac,
    dom_ntce_profile,
    dom_wire::object,
    domains::Session,
    exit::Outcome,
};

/// The permission `command` needs: reads for the displays, `Write` for every change.
const fn permission(command: &NtceCommand) -> Permission {
    match command {
        NtceCommand::Show
        | NtceCommand::Status
        | NtceCommand::Table {
            table: _,
            offset: _,
            limit: _,
        }
        | NtceCommand::Hosts {
            offset: _,
            limit: _,
        } => Permission::Read,
        NtceCommand::Qos { state: _ }
        | NtceCommand::QosPriority {
            category: _,
            priority: _,
            reset: _,
        }
        | NtceCommand::Analyser { flag: _, state: _ }
        | NtceCommand::UpstreamLimit {
            interface: _,
            direction: _,
            rate: _,
            auto: _,
        }
        | NtceCommand::RemoveUpstreamLimit {
            interface: _,
            direction: _,
        }
        | NtceCommand::Profile(_)
        | NtceCommand::Assign(_) => Permission::Write,
    }
}

/// The domain's table for the command-line choice.
const fn table(choice: TableChoice) -> Table {
    match choice {
        TableChoice::Applications => Table::Applications,
        TableChoice::Groups => Table::Groups,
        TableChoice::Groupsets => Table::Groupsets,
        TableChoice::Attributes => Table::Attributes,
        TableChoice::Oses => Table::Oses,
    }
}

/// The domain's direction for the command-line choice.
const fn direction(choice: DirectionChoice) -> Direction {
    match choice {
        DirectionChoice::Input => Direction::Input,
        DirectionChoice::Output => Direction::Output,
    }
}

/// Runs an `ntce` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn ntce(ctx: &Ctx, command: NtceCommand) -> Outcome {
    let session = Session::open(ctx, permission(&command)).await?;
    let router = session.router();
    let operation = match command {
        NtceCommand::Show => return session.show(&ntce::read_configuration(router).await?),
        NtceCommand::Status => return session.show(&ntce::read_status(router).await?),
        NtceCommand::Table {
            table: chosen,
            offset,
            limit,
        } => {
            let page = Page::new(offset, limit);
            return session.show(&ntce::read_table(router, table(chosen), page).await?);
        }
        NtceCommand::Hosts { offset, limit } => {
            return session.show(&ntce::read_hosts(router, Page::hosts(offset, limit)).await?);
        }
        NtceCommand::Profile(profile) => return profile_command(&session, profile).await,
        NtceCommand::Assign(assign) => plan_assign(&session, assign).await?,
        NtceCommand::Qos { state } => ntce::plan_qos(router, state.enabled()).await?,
        NtceCommand::QosPriority {
            category,
            priority: chosen_priority,
            reset,
        } => match (chosen_priority, reset) {
            (Some(priority), false) => ntce::plan_qos_priority(router, &category, priority).await?,
            (None, true) => ntce::plan_qos_priority_reset(router, &category).await?,
            (Some(_) | None, true | false) => return Err(DomainError::InvalidResponse.into()),
        },
        NtceCommand::Analyser { flag, state } => {
            ntce::plan_flag(router, flag_of(flag), state.enabled())?
        }
        NtceCommand::UpstreamLimit {
            interface,
            direction: chosen,
            rate: typed_rate,
            auto,
        } => {
            let rate = if auto {
                Rate::Auto
            } else {
                Rate::limit(typed_rate.ok_or(DomainError::InvalidResponse)?)?
            };
            ntce::plan_upstream_limit(router, &object(&interface)?, direction(chosen), rate).await?
        }
        NtceCommand::RemoveUpstreamLimit {
            interface,
            direction: chosen,
        } => ntce::plan_upstream_remove(router, &object(&interface)?, direction(chosen)).await?,
    };
    run(&session, &operation).await
}

/// The domain's switch for the command-line choice.
const fn flag_of(choice: AnalyserChoice) -> ntce::qos::Flag {
    match choice {
        AnalyserChoice::MemoryWatcher => ntce::qos::Flag::MemoryWatcher,
        AnalyserChoice::Debug => ntce::qos::Flag::Debug,
    }
}

/// Runs the planned change through the change workflow.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: the change may apply before cancellation.
pub(super) async fn run(session: &Session<'_>, operation: &ChangeOp) -> Outcome {
    session
        .change(Gate::of(operation), async |changes, _context| {
            Ok(applied(ntce::apply(changes, operation).await?.unsaved))
        })
        .await
}

/// Runs a `profile` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
async fn profile_command(session: &Session<'_>, command: ProfileCommand) -> Outcome {
    dom_ntce_profile::profile(session, command).await
}

/// Plans an assignment command.
///
/// # Errors
///
/// Returns the command's failure with its exit code: an address that is no MAC address, a
/// profile or interface the router does not list, an assignment it does not hold.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_assign(session: &Session<'_>, command: AssignCommand) -> Outcome<ChangeOp> {
    let router = session.router();
    Ok(match command {
        AssignCommand::Host { mac, profile } => {
            ntce::filter::plan_assign_host(router, typed_mac(&mac)?, &profile).await?
        }
        AssignCommand::RemoveHost { mac, profile } => {
            ntce::filter::plan_remove_assign_host(router, typed_mac(&mac)?, profile.as_deref())
                .await?
        }
        AssignCommand::Interface { interface, profile } => {
            ntce::filter::plan_assign_interface(router, &object(&interface)?, &profile).await?
        }
        AssignCommand::RemoveInterface { interface, profile } => {
            ntce::filter::plan_remove_assign_interface(
                router,
                &object(&interface)?,
                profile.as_deref(),
            )
            .await?
        }
    })
}
