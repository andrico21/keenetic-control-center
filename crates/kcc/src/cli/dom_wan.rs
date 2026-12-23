//! The `wan` commands.

use kcc_app::permissions::Permission;
use kcc_domain::{
    interfaces,
    wan::{self, StaticAddress, host_uniq, on_demand},
};

use super::{
    args_dom_link::WanCommand, context::Ctx, dom_net::new_secret, dom_wire::object,
    domains::Session, exit::Outcome,
};

/// Runs a `wan` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn wan(ctx: &Ctx, command: WanCommand) -> Outcome {
    let session = Session::open(ctx, permission(&command)).await?;
    let router = session.router();
    let (name, operation) = match command {
        WanCommand::List => return session.show(&wan::read_connections(router).await?),
        WanCommand::HostUniqList => return session.show(&host_uniq::read(router).await?),
        WanCommand::HostUniq { name, value } => {
            let operation = host_uniq::plan(router, &name, Some(&value)).await?;
            (object(&name)?, operation)
        }
        WanCommand::HostUniqClear { name } => {
            let operation = host_uniq::plan(router, &name, None).await?;
            (object(&name)?, operation)
        }
        WanCommand::OnDemandList => return session.show(&on_demand::read(router).await?),
        WanCommand::OnDemand { name, state } => {
            let operation = on_demand::plan_enabled(router, &name, state.enabled()).await?;
            (object(&name)?, operation)
        }
        WanCommand::OnDemandTimeout { name, seconds } => {
            let operation = on_demand::plan_timeout(router, &name, Some(seconds)).await?;
            (object(&name)?, operation)
        }
        WanCommand::OnDemandTimeoutReset { name } => {
            let operation = on_demand::plan_timeout(router, &name, None).await?;
            (object(&name)?, operation)
        }
        WanCommand::Identity { name, identity } => {
            let object_name = object(&name)?;
            let operation = wan::plan_identity(router, &object_name, &identity).await?;
            (object_name, operation)
        }
        WanCommand::Password { name } => {
            let object_name = object(&name)?;
            let operation =
                wan::plan_password(router, &object_name, new_secret(ctx, &name)?).await?;
            (object_name, operation)
        }
        WanCommand::Priority { name, value } => {
            let object_name = object(&name)?;
            let operation = wan::plan_priority(router, &object_name, value).await?;
            (object_name, operation)
        }
        WanCommand::Mtu { name, value } => {
            let object_name = object(&name)?;
            let operation = wan::plan_mtu(router, &object_name, value).await?;
            (object_name, operation)
        }
        WanCommand::DefaultRoute { name, state } => {
            let object_name = object(&name)?;
            let operation = wan::plan_default_route(router, &object_name, state.enabled()).await?;
            (object_name, operation)
        }
        WanCommand::Create { name } => {
            let object_name = object(&name)?;
            let operation = wan::plan_create(router, &object_name).await?;
            (object_name, operation)
        }
        WanCommand::Delete { name } => {
            let object_name = object(&name)?;
            let operation = wan::plan_delete(router, &object_name).await?;
            (object_name, operation)
        }
        WanCommand::Static {
            name,
            address,
            mask,
        } => {
            let object_name = object(&name)?;
            let verdict = interfaces::detect_management(router, &object_name).await?;
            let addressing = StaticAddress::new(address, mask);
            let operation = wan::plan_static_address(router, addressing, verdict)?;
            (object_name, operation)
        }
        WanCommand::Dhcp { name } => {
            let object_name = object(&name)?;
            let verdict = interfaces::detect_management(router, &object_name).await?;
            let operation = wan::plan_dhcp(router, verdict)?;
            (object_name, operation)
        }
        WanCommand::ConnectVia { name, via } => {
            let object_name = object(&name)?;
            let operation = wan::plan_connect_via(router, &object_name, &object(&via)?).await?;
            (object_name, operation)
        }
    };
    session
        .cli(&operation, wan::change_request(&name, &operation)?)
        .await
}

/// The permission `command` needs.
const fn permission(command: &WanCommand) -> Permission {
    match *command {
        WanCommand::List | WanCommand::HostUniqList | WanCommand::OnDemandList => Permission::Read,
        WanCommand::HostUniq { name: _, value: _ }
        | WanCommand::OnDemand { name: _, state: _ }
        | WanCommand::OnDemandTimeout {
            name: _,
            seconds: _,
        }
        | WanCommand::OnDemandTimeoutReset { name: _ }
        | WanCommand::HostUniqClear { name: _ }
        | WanCommand::Identity {
            name: _,
            identity: _,
        }
        | WanCommand::Password { name: _ }
        | WanCommand::Priority { name: _, value: _ }
        | WanCommand::Mtu { name: _, value: _ }
        | WanCommand::DefaultRoute { name: _, state: _ }
        | WanCommand::Create { name: _ }
        | WanCommand::Delete { name: _ }
        | WanCommand::Static {
            name: _,
            address: _,
            mask: _,
        }
        | WanCommand::Dhcp { name: _ }
        | WanCommand::ConnectVia { name: _, via: _ } => Permission::Write,
    }
}
