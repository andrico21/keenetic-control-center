//! Client commands: the client list, registrations, access and hotspot policies.

use kcc_app::permissions::Permission;
use kcc_domain::{
    ChangeOp, DomainError,
    clients::{self, Access, Client, PolicySelection},
    traffic_shape::{
        self,
        model::{Shape, SpeedLimit},
    },
};
use kcc_i18n::keys;
use kcc_rci::Mac;
use serde_json::json;

use super::{
    args_dom_lan::{ClientsCommand, SelectionArgs},
    args_dom_speed::ClientSpeedCommand,
    change::{Gate, applied},
    context::Ctx,
    dom_charts,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// The permission `command` needs: reads for the lists, `Write` for every change.
const fn clients_permission(command: &ClientsCommand) -> Permission {
    match command {
        ClientsCommand::List
        | ClientsCommand::Show { mac: _ }
        | ClientsCommand::Traffic(_)
        | ClientsCommand::Speed(ClientSpeedCommand::SpeedLimits) => Permission::Read,
        ClientsCommand::Register { mac: _, name: _ }
        | ClientsCommand::Remove { mac: _ }
        | ClientsCommand::Access { mac: _, state: _ }
        | ClientsCommand::Schedule {
            mac: _,
            schedule: _,
        }
        | ClientsCommand::Policy { mac: _, policy: _ }
        | ClientsCommand::Priority {
            mac: _,
            priority: _,
        }
        | ClientsCommand::Wake { mac: _ }
        | ClientsCommand::Speed(
            ClientSpeedCommand::SpeedLimit {
                mac: _,
                rate: _,
                upstream: _,
                schedule: _,
            }
            | ClientSpeedCommand::RemoveSpeedLimit { mac: _ }
            | ClientSpeedCommand::SpeedLimitUnregistered {
                rate: _,
                upstream: _,
            }
            | ClientSpeedCommand::RemoveSpeedLimitUnregistered,
        )
        | ClientsCommand::DefaultPolicy(_)
        | ClientsCommand::InterfacePolicy {
            interface: _,
            selection: _,
        } => Permission::Write,
    }
}

/// Runs a `clients` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn clients(ctx: &Ctx, command: ClientsCommand) -> Outcome {
    let permission = clients_permission(&command);
    let session = Session::open(ctx, permission).await?;
    let router = session.router();
    let operation = match command {
        ClientsCommand::List => return list_clients(&session).await,
        ClientsCommand::Traffic(traffic) => return dom_charts::traffic(&session, traffic).await,
        ClientsCommand::Speed(ClientSpeedCommand::SpeedLimits) => {
            return session.show(&traffic_shape::read_shapes(router).await?);
        }
        ClientsCommand::Speed(speed) => {
            let operation = plan_speed(&session, speed).await?;
            return session
                .change(Gate::of(&operation), async |changes, _context| {
                    Ok(applied(
                        traffic_shape::apply(changes, &operation).await?.unsaved,
                    ))
                })
                .await;
        }
        ClientsCommand::Show { mac } => return session.show(&known(&session, &mac).await?),
        ClientsCommand::Register { mac, name } => {
            clients::plan_register(router, typed_mac(&mac)?, &name)?
        }
        ClientsCommand::Remove { mac } => clients::plan_remove(router, &mac)?,
        ClientsCommand::Wake { mac } => clients::plan_wake(router, &mac)?,
        ClientsCommand::Access { mac, state } => {
            let client = known(&session, &mac).await?;
            let access = if state.enabled() {
                Access::Permit
            } else {
                Access::Deny
            };
            clients::plan_access(
                router,
                &client,
                &clients::registration_name(&client),
                access,
            )?
        }
        ClientsCommand::Schedule { mac, schedule } => {
            let client = known(&session, &mac).await?;
            clients::plan_schedule(
                router,
                &client,
                &clients::registration_name(&client),
                &schedule,
            )?
        }
        ClientsCommand::Policy { mac, policy } => {
            let client = known(&session, &mac).await?;
            clients::plan_policy(
                router,
                &client,
                &clients::registration_name(&client),
                &policy,
            )?
        }
        ClientsCommand::Priority { mac, priority } => {
            let client = known(&session, &mac).await?;
            clients::plan_priority(
                router,
                &client,
                &clients::registration_name(&client),
                priority,
            )?
        }
        ClientsCommand::DefaultPolicy(chosen) => {
            clients::plan_default_policy(router, selection(&chosen))?
        }
        ClientsCommand::InterfacePolicy {
            interface,
            selection: chosen,
        } => clients::plan_interface_policy(router, &interface, selection(&chosen))?,
    };
    session
        .change(Gate::of(&operation), async |changes, context| {
            Ok(applied(
                clients::apply(changes, context, &operation).await?.unsaved,
            ))
        })
        .await
}

/// Plans a speed-limit command of `clients`.
///
/// # Errors
///
/// Returns the command's failure with its exit code: a rate outside the range, a limit the
/// router does not list for a removal, a MAC address that is not one.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_speed(session: &Session<'_>, command: ClientSpeedCommand) -> Outcome<ChangeOp> {
    let router = session.router();
    let shape = |rate: u32, upstream: Option<u32>, schedule: Option<&str>| -> Outcome<Shape> {
        let mut shape = Shape::new(SpeedLimit::new(rate)?);
        if let Some(upload) = upstream {
            shape = shape.with_upstream(SpeedLimit::new(upload)?);
        }
        if let Some(schedule_name) = schedule {
            shape = shape.with_schedule(
                schedule_name
                    .parse()
                    .map_err(|_error| DomainError::InvalidCliToken)?,
            );
        }
        Ok(shape)
    };
    Ok(match command {
        ClientSpeedCommand::SpeedLimit {
            mac,
            rate,
            upstream,
            schedule,
        } => {
            traffic_shape::plan_client(
                router,
                typed_mac(&mac)?,
                &shape(rate, upstream, schedule.as_deref())?,
            )
            .await?
        }
        ClientSpeedCommand::RemoveSpeedLimit { mac } => {
            traffic_shape::plan_remove_client(router, typed_mac(&mac)?).await?
        }
        ClientSpeedCommand::SpeedLimitUnregistered { rate, upstream } => {
            traffic_shape::plan_unregistered(router, &shape(rate, upstream, None)?).await?
        }
        ClientSpeedCommand::RemoveSpeedLimitUnregistered => {
            traffic_shape::plan_remove_unregistered(router).await?
        }
        ClientSpeedCommand::SpeedLimits => return Err(DomainError::InvalidResponse.into()),
    })
}

/// Prints the client table with localized headers.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn list_clients(session: &Session<'_>) -> Outcome {
    let list = clients::read_clients(session.router()).await?;
    let cell = |value: Option<&String>| value.cloned().unwrap_or_default();
    let rows = list
        .iter()
        .map(|client| {
            vec![
                cell(client.mac.as_ref()),
                cell(client.ip.as_ref()),
                cell(client.name.as_ref()),
                cell(client.interface.as_ref()),
                cell(client.access.as_ref()),
            ]
        })
        .collect::<Vec<_>>();
    session.table(
        &json!({ "clients": list }),
        &[
            keys::CLI_COL_MAC,
            keys::CLI_COL_ADDRESS,
            keys::CLI_COL_NAME,
            keys::CLI_COL_INTERFACE,
            keys::CLI_COL_ACCESS,
        ],
        &rows,
    )
}

/// The client with `mac`, or a usage failure.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn known(session: &Session<'_>, mac: &str) -> Outcome<Client> {
    clients::read_client(session.router(), mac)
        .await?
        .ok_or_else(|| Failure::message(Exit::Usage, keys::CLI_NOT_FOUND, &[("name", mac)]))
}

/// `mac` as a MAC address.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`], like any value that is not one router CLI
/// word, when `mac` is not six colon-separated hexadecimal pairs.
pub(crate) fn typed_mac(mac: &str) -> Result<Mac, DomainError> {
    mac.parse().map_err(|_error| DomainError::InvalidCliToken)
}

/// The hotspot policy chosen on the command line.
fn selection(args: &SelectionArgs) -> PolicySelection<'_> {
    match (args.permit, args.policy.as_deref()) {
        (true, _) => PolicySelection::Access(Access::Permit),
        (false, Some(name)) => PolicySelection::Policy(name),
        (false, None) => PolicySelection::Access(Access::Deny),
    }
}
