//! Mesh settings and automatic-update policy commands.

use kcc_app::permissions::Permission;
use kcc_domain::{
    components,
    mesh::{self, log::DEFAULT_LINES, settings::MeshSetting},
};

use super::{
    args_dom_mesh::{AutoUpdateCommand, MeshSettingCommand},
    domains::Session,
    exit::Outcome,
};

/// The permission a mesh settings command needs.
pub(crate) const fn setting_permission(command: &MeshSettingCommand) -> Permission {
    match command {
        MeshSettingCommand::Settings | MeshSettingCommand::Log { lines: _ } => Permission::Read,
        MeshSettingCommand::Backhaul { state: _ }
        | MeshSettingCommand::AutoApShutdown { state: _ }
        | MeshSettingCommand::MemberChannel {
            member: _,
            channel: _,
        }
        | MeshSettingCommand::RemoveMemberChannel { member: _ } => Permission::Write,
    }
}

/// The permission an automatic-update command needs.
pub(crate) const fn policy_permission(command: &AutoUpdateCommand) -> Permission {
    match command {
        AutoUpdateCommand::AutoUpdate { state: None } => Permission::Read,
        AutoUpdateCommand::AutoUpdate { state: Some(_) }
        | AutoUpdateCommand::ResetAutoUpdateChannel
        | AutoUpdateCommand::ClearAutoUpdateSchedule => Permission::Write,
    }
}

/// Runs a mesh settings command in `session`, opened with [`setting_permission`].
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn setting(session: &Session<'_>, command: MeshSettingCommand) -> Outcome {
    let router = session.router();
    let wanted = match command {
        MeshSettingCommand::Settings => {
            return session.show(&mesh::settings::read_settings(router).await?);
        }
        MeshSettingCommand::Log { lines } => {
            return session
                .show(&mesh::log::read_log(router, lines.unwrap_or(DEFAULT_LINES)).await?);
        }
        MeshSettingCommand::Backhaul { state } => MeshSetting::BackhaulShutdown(state.enabled()),
        MeshSettingCommand::AutoApShutdown { state } => {
            MeshSetting::AutoApShutdown(state.enabled())
        }
        MeshSettingCommand::MemberChannel { member, channel } => MeshSetting::MemberChannel {
            member,
            channel: Some(channel),
        },
        MeshSettingCommand::RemoveMemberChannel { member } => MeshSetting::MemberChannel {
            member,
            channel: None,
        },
    };
    let operation = mesh::settings::plan_setting(router, &wanted).await?;
    session
        .cli(&operation, mesh::change_request(&operation)?)
        .await
}

/// Runs an automatic-update command in `session`, opened with [`policy_permission`].
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn policy(session: &Session<'_>, command: AutoUpdateCommand) -> Outcome {
    let router = session.router();
    let operation = match command {
        AutoUpdateCommand::AutoUpdate { state: None } => {
            return session.show(&components::auto_update::read(router).await?);
        }
        AutoUpdateCommand::AutoUpdate { state: Some(state) } => {
            components::auto_update::plan_enabled(router, state.enabled())?
        }
        AutoUpdateCommand::ResetAutoUpdateChannel => {
            components::auto_update::plan_channel_reset(router)?
        }
        AutoUpdateCommand::ClearAutoUpdateSchedule => {
            components::auto_update::plan_schedule_clear(router)?
        }
    };
    components::auto_update::require_listed(router, &operation).await?;
    session
        .cli(&operation, components::change_request(&operation)?)
        .await
}
