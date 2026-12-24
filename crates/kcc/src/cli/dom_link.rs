//! Interface and mesh commands.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    interfaces::{self, SecurityLevel},
    mesh::{self, RebootError},
};
use kcc_i18n::keys;
use serde_json::json;

use super::{
    args_dom_admin::LevelChoice,
    args_dom_link::{InterfacesCommand, MeshCommand},
    change::{Gate, applied},
    context::Ctx,
    dom_mesh, dom_options,
    dom_wire::object,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// Runs an `interfaces` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn interfaces(ctx: &Ctx, command: InterfacesCommand) -> Outcome {
    if let InterfacesCommand::Link(link) = command {
        return dom_options::link(ctx, link).await;
    }
    let permission = match command {
        InterfacesCommand::List
        | InterfacesCommand::Show { name: _ }
        | InterfacesCommand::DslStats { name: _ }
        | InterfacesCommand::Stats => Permission::Read,
        InterfacesCommand::Up { name: _ }
        | InterfacesCommand::Down { name: _ }
        | InterfacesCommand::Description { name: _, text: _ }
        | InterfacesCommand::SecurityLevel { name: _, level: _ } => Permission::Write,
        InterfacesCommand::Link(_) => return Err(Failure::from(DomainError::InvalidResponse)),
    };
    let session = Session::open(ctx, permission).await?;
    let router = session.router();
    let (name, operation) = match command {
        InterfacesCommand::List if session.may_reveal() => {
            return session.show(&interfaces::read_interfaces_revealed(router).await?);
        }
        InterfacesCommand::List => {
            return session.show(&interfaces::read_interfaces(router).await?);
        }
        InterfacesCommand::Stats => {
            return session.show(&interfaces::read_statistics(router).await?);
        }
        InterfacesCommand::DslStats { name } => {
            return session.show(&interfaces::dsl::read_stats(router, &name).await?);
        }
        InterfacesCommand::Show { name } if session.may_reveal() => {
            let shown = interfaces::read_interface_revealed(router, &object(&name)?).await?;
            return session.show(&shown);
        }
        InterfacesCommand::Show { name } => {
            return session.show(&interfaces::read_interface(router, &object(&name)?).await?);
        }
        InterfacesCommand::Up { name } => {
            let object_name = object(&name)?;
            let operation = interfaces::plan_up(router, &object_name)?;
            (object_name, operation)
        }
        InterfacesCommand::Down { name } => {
            let object_name = object(&name)?;
            let verdict = interfaces::detect_management(router, &object_name).await?;
            let operation = interfaces::plan_down(router, &object_name, verdict)?;
            (object_name, operation)
        }
        InterfacesCommand::Description { name, text } => {
            let object_name = object(&name)?;
            let operation = interfaces::plan_description(router, &object_name, &text)?;
            (object_name, operation)
        }
        InterfacesCommand::Link(_) => return Err(Failure::from(DomainError::InvalidResponse)),
        InterfacesCommand::SecurityLevel { name, level } => {
            let object_name = object(&name)?;
            let zone = match level {
                LevelChoice::Public => SecurityLevel::Public,
                LevelChoice::Private => SecurityLevel::Private,
                LevelChoice::Protected => SecurityLevel::Protected,
            };
            let verdict = interfaces::detect_management(router, &object_name).await?;
            let operation = interfaces::plan_security_level(router, &object_name, zone, verdict)?;
            (object_name, operation)
        }
    };
    session
        .change(Gate::of(&operation), async |changes, _context| {
            let result = interfaces::apply(changes, &name, &operation)
                .await
                .map_err(Failure::from)?;
            Ok(applied(result.unsaved))
        })
        .await
}

/// Runs a `mesh` command; a member reboot needs the member id typed twice.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn mesh(ctx: &Ctx, command: MeshCommand) -> Outcome {
    if let MeshCommand::Reboot {
        member,
        confirm_member,
    }
    | MeshCommand::RemoveMember {
        member,
        confirm_member,
    } = &command
        && confirm_member != member
    {
        return Err(Failure::message(
            Exit::Policy,
            keys::CLI_CONFIRM_MISSING,
            &[("router", member)],
        ));
    }
    let permission = match &command {
        MeshCommand::Members | MeshCommand::Associations => Permission::Read,
        MeshCommand::UpdateCheck { member: _ }
        | MeshCommand::UpdateStart { member: _ }
        | MeshCommand::Acquire { candidate: _ } => Permission::Write,
        MeshCommand::Reboot {
            member: _,
            confirm_member: _,
        }
        | MeshCommand::RemoveMember {
            member: _,
            confirm_member: _,
        } => Permission::Destructive,
        MeshCommand::Setting(setting) => dom_mesh::setting_permission(setting),
    };
    let session = Session::open(ctx, permission).await?;
    let router = session.router();
    let operation = match command {
        MeshCommand::Members => return session.show(&mesh::read_members(router).await?),
        MeshCommand::Associations => return session.show(&mesh::read_associations(router).await?),
        MeshCommand::UpdateCheck { member } => mesh::plan_update_check(router, &member)?,
        MeshCommand::UpdateStart { member } => mesh::plan_update_start(router, &member)?,
        MeshCommand::Acquire { candidate } => mesh::plan_acquire(router, &candidate)?,
        MeshCommand::Setting(setting) => return dom_mesh::setting(&session, setting).await,
        MeshCommand::RemoveMember {
            member,
            confirm_member: _,
        } => mesh::removal::plan_remove(router, &member).await?,
        MeshCommand::Reboot {
            member,
            confirm_member,
        } => {
            let gate = Gate::new(Risk::Destructive, Permission::Destructive, false);
            return session
                .change(gate, async |changes, context| {
                    drop(
                        mesh::reboot_member(changes, context, &member, &confirm_member)
                            .await
                            .map_err(reboot_failure)?,
                    );
                    Ok(json!({ "applied": true, "rebooting": member }))
                })
                .await;
        }
    };
    session
        .cli(&operation, mesh::change_request(&operation)?)
        .await
}

/// Maps a mesh reboot failure.
fn reboot_failure(error: RebootError) -> Failure {
    match error {
        RebootError::Domain(domain) => Failure::from(domain),
        RebootError::Workflow(workflow) => Failure::from(workflow),
        RebootError::ConfirmationMismatch | _ => Failure::text(Exit::Policy, &error),
    }
}
