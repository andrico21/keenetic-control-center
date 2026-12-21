//! `hotspot filter` commands: the keyword filter's profiles and assignments.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_domain::{
    ChangeOp,
    ntce::keyword::{
        self,
        add::{ProfileAddError, ProfileSpec},
        profile::ProfileEdit,
    },
};

use super::{
    args_dom_hotspot::{EditCommand, FilterCommand, HotspotCommand},
    args_dom_ntce::AssignCommand,
    change::{Gate, applied},
    context::Ctx,
    dom_clients::typed_mac,
    dom_wire::object,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The permission `command` needs: a read for the display, `Write` for every change.
const fn permission(command: &FilterCommand) -> Permission {
    match command {
        FilterCommand::Show => Permission::Read,
        FilterCommand::Add {
            name: _,
            description: _,
            object_group: _,
            schedule: _,
            enable: _,
        }
        | FilterCommand::Edit { name: _, change: _ }
        | FilterCommand::Remove { name: _ }
        | FilterCommand::Assign(_) => Permission::Write,
    }
}

/// The failure of a profile addition: the error that stopped it, under its exit code, and what
/// it left on the router.
fn add_failure(name: &str, error: ProfileAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The change of a profile the command asks for.
///
/// # Errors
///
/// Returns the command's failure with its exit code: a schedule that is no object name.
fn edit(change: EditCommand) -> Outcome<ProfileEdit> {
    Ok(match change {
        EditCommand::Description { text } => ProfileEdit::Description(Some(text)),
        EditCommand::ClearDescription => ProfileEdit::Description(None),
        EditCommand::ObjectGroup { group } => ProfileEdit::ObjectGroup(Some(group)),
        EditCommand::ClearObjectGroup => ProfileEdit::ObjectGroup(None),
        EditCommand::Schedule { schedule } => ProfileEdit::Schedule(Some(object(&schedule)?)),
        EditCommand::ClearSchedule => ProfileEdit::Schedule(None),
        EditCommand::Enable => ProfileEdit::Enabled(true),
        EditCommand::Disable => ProfileEdit::Enabled(false),
    })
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
            keyword::plan_assign_host(router, typed_mac(&mac)?, &profile).await?
        }
        AssignCommand::RemoveHost { mac, profile } => {
            keyword::plan_remove_assign_host(router, typed_mac(&mac)?, profile.as_deref()).await?
        }
        AssignCommand::Interface { interface, profile } => {
            keyword::plan_assign_interface(router, &object(&interface)?, &profile).await?
        }
        AssignCommand::RemoveInterface { interface, profile } => {
            keyword::plan_remove_assign_interface(router, &object(&interface)?, profile.as_deref())
                .await?
        }
    })
}

/// Runs a `hotspot` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation; a profile addition dropped between its
// changes leaves the profile it built.
pub(crate) async fn hotspot(ctx: &Ctx, HotspotCommand::Filter(command): HotspotCommand) -> Outcome {
    let session = Session::open(ctx, permission(&command)).await?;
    let router = session.router();
    let operation = match command {
        FilterCommand::Show => {
            return session.show(&keyword::read_configuration(router).await?);
        }
        FilterCommand::Add {
            name,
            description,
            object_group,
            schedule,
            enable,
        } => {
            let mut spec = ProfileSpec::new(name.clone());
            spec.description = description;
            spec.object_group = object_group;
            spec.schedule = schedule.as_deref().map(object).transpose()?;
            spec.enabled = enable;
            let planned = keyword::plan_add(router, &spec).await?;
            return session
                .change(Gate::of(&planned), async |changes, context| {
                    let result = keyword::apply_add(changes, context, &spec)
                        .await
                        .map_err(|error| add_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        FilterCommand::Edit { name, change } => {
            keyword::plan_edit(router, &name, &edit(change)?).await?
        }
        FilterCommand::Remove { name } => keyword::plan_remove(router, &name).await?,
        FilterCommand::Assign(assign) => plan_assign(&session, assign).await?,
    };
    session
        .change(Gate::of(&operation), async |changes, _context| {
            Ok(applied(keyword::apply(changes, &operation).await?.unsaved))
        })
        .await
}
