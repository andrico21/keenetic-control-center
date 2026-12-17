//! Packet capture, cable test and self-test commands.

use kcc_domain::{
    DomainError,
    monitor::{
        self, plan, read,
        spec::{RawRule, RuleSpec},
    },
};
use kcc_rci::ObjectName;

use super::{
    args_dom_monitor::{MonitorCommand, RuleArguments},
    context::Ctx,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The interface `text`, a refusal before any request when it cannot be one.
///
/// # Errors
///
/// Returns a validation failure for text that is not an interface name.
fn interface(text: &str) -> Outcome<ObjectName> {
    text.parse()
        .map_err(|_error| Failure::from(DomainError::InvalidCliToken))
}

/// The rule the arguments of `kcc monitor set` describe.
///
/// # Errors
///
/// Returns the domain's validation failure for a field outside its bound.
fn rule(arguments: &RuleArguments) -> Outcome<RuleSpec> {
    Ok(RuleSpec::parse(&RawRule {
        direction: arguments.direction.as_deref(),
        buffer_kb: arguments.buffer_kb.as_deref(),
        capture_kb: arguments.capture_kb.as_deref(),
        timeout_ms: arguments.timeout_ms.as_deref(),
        frame_bytes: arguments.max_frame.as_deref(),
        filter: arguments.filter.as_deref(),
        promiscuous: arguments.promiscuous,
        monitor_mode: arguments.monitor_mode,
    })?)
}

/// Runs a `monitor` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn monitor(ctx: &Ctx, command: MonitorCommand) -> Outcome {
    let session = Session::open_permissions(ctx, command.permissions()).await?;
    let router = session.router();
    match command {
        MonitorCommand::Rules => session.show(&read::rules(router).await?),
        MonitorCommand::Status => session.show(&read::status(router).await?),
        MonitorCommand::SelfTest => session.show(&read::self_test(router).await?),
        MonitorCommand::CableResult { port } => {
            let name = interface(&port)?;
            session.show(&read::cable_result(router, name.as_str()).await?)
        }
        MonitorCommand::Set(arguments) => {
            let name = interface(&arguments.interface)?;
            let operation = plan::plan_set(router, &name, &rule(&arguments)?).await?;
            let request = monitor::change_request(&operation, name.as_str());
            session.cli(&operation, request).await
        }
        MonitorCommand::Start { interface: text } => {
            let name = interface(&text)?;
            let operation = plan::plan_start(router, &name).await?;
            let request = monitor::change_request(&operation, name.as_str());
            session.cli(&operation, request).await
        }
        MonitorCommand::Reset { interface: text } => {
            let name = interface(&text)?;
            let operation = plan::plan_reset(router, &name).await?;
            let request = monitor::change_request(&operation, name.as_str());
            session.cli(&operation, request).await
        }
        MonitorCommand::CableTest { port } => {
            let name = interface(&port)?;
            let operation = plan::plan_cable_test(router, &name).await?;
            let request = monitor::change_request(&operation, name.as_str());
            session.cli(&operation, request).await
        }
    }
}
