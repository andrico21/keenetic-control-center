//! Plans for packet capture and the cable test.
//!
//! Every plan names an interface the router lists, in its exact spelling (a case variant or
//! a number is refused and nothing is sent), and writes the lines of that interface under the
//! row's own id. A rule is set without switching the capture on; starting is a second plan
//! that reads the rule first and refuses a capture nothing bounds. The catalog classes every
//! `monitor` command Destructive (a capture writes to the router's storage), and these plans
//! keep that class for the rule, the start and the reset alike. Every plan needs the
//! `Diagnostics` permission, and a Destructive one needs `Destructive` besides.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand, VerificationSpec},
};
use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use serde_json::json;

use super::{
    models::CaptureRule,
    read::{rules_in, status},
    spec::RuleSpec,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    interfaces::read_interfaces,
    planning::validate,
    pointer,
    system::setting::{self, Lines, checked, invalid, present, running_lines, words},
};

/// The words every capture line starts with.
const FAMILY: [&str; 3] = ["monitor", "capture", "interface"];

/// The interface `name` as the router lists it: the row's own id, or its key.
///
/// With `ports_only` only an Ethernet port counts: a cable test has nothing to test on
/// another interface.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no row carries exactly that name as its key or
/// its `id` (another letter case is another name), [`DomainError::Validation`] for a row
/// that is not an Ethernet port when `ports_only`, and [`DomainError::ItemAmbiguous`] when
/// more than one row carries it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, name: &ObjectName, ports_only: bool) -> Result<ObjectName> {
    let rows = read_interfaces(router).await?;
    let mut named = rows.iter().filter(|(key, row)| {
        key.as_str() == name.as_str() || row.id.as_deref() == Some(name.as_str())
    });
    let (key, row) = named.next().ok_or(DomainError::ItemAbsent)?;
    if named.next().is_some() {
        return Err(DomainError::ItemAmbiguous);
    }
    if ports_only && row.kind.as_deref() != Some("Port") {
        return Err(invalid("name"));
    }
    ObjectName::try_from(row.id.clone().unwrap_or_else(|| key.clone()))
        .map_err(|_error| DomainError::InvalidResponse)
}

/// The configured capture lines that are not the line of the same interface and field as
/// any of `replaced`: the lines a change of `replaced` must leave configured.
fn kept(lines: &Lines, replaced: &[Vec<String>]) -> Vec<Vec<String>> {
    let identity = |line: &[String]| line.get(..5).map(<[String]>::to_vec);
    setting::starting(lines, &FAMILY)
        .filter(|line| {
            !replaced
                .iter()
                .any(|new| identity(new).is_some() && identity(new) == identity(line))
        })
        .cloned()
        .collect()
}

/// Plans giving the interface `name` the capture rule `spec`: the rule's lines as one change
/// that never switches the capture on, each read back, every other capture line kept.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for an interface the router does not list,
/// [`DomainError::Validation`] when the router's catalog lacks the command (firmware without
/// the capture family), [`DomainError::InvalidCliToken`] for a filter that does not quote,
/// and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_set(router: &RouterCtx, name: &ObjectName, spec: &RuleSpec) -> Result<ChangeOp> {
    let port = listed(router, name, false).await?;
    let base = format!("monitor capture interface {port}");
    let sent = spec.lines(&base);
    let lines = running_lines(router).await?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Destructive,
        Permission::Diagnostics,
        false,
    );
    for line in &sent {
        let planned = setting::plan(router, line, Permission::Diagnostics)?;
        operation.risk = operation.risk.max(planned.risk);
        for command in planned.commands {
            operation.push(command);
        }
    }
    let mut new: Vec<Vec<String>> = sent
        .iter()
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .collect();
    if let Some(filter) = spec.filter() {
        // The catalog parses a CLI line word by word, so the filter's spaces would make it
        // several arguments: it is validated as the one argument it is and sent quoted.
        let validated = validate(
            router,
            "monitor capture interface filter",
            &json!({"bpf-program": filter}),
        )?;
        let line = format!("{base} filter {}", cli_token::quoted(filter)?);
        operation.risk = operation.risk.max(validated.risk);
        operation.push(CliCommand::new(line, validated)?);
        new.push(words(&[
            "monitor",
            "capture",
            "interface",
            port.as_str(),
            "filter",
            filter,
        ]));
    }
    let mut planned = checked(operation, &kept(&lines, &new))?;
    // The line a replaced field held before is gone: a router that took the new line beside
    // the old one fails the check.
    planned.verify.extend(
        setting::starting(&lines, &FAMILY)
            .filter(|old| {
                !new.contains(old) && new.iter().any(|line| line.get(..5) == old.get(..5))
            })
            .map(|old| present(old, false)),
    );
    Ok(planned)
}

/// The rule of `port` and whether a capture on it runs, as the router reports.
///
/// # Errors
///
/// As [`status`] and [`running_lines`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
async fn standing(
    router: &RouterCtx,
    port: &ObjectName,
) -> Result<(Lines, Option<CaptureRule>, bool)> {
    let lines = running_lines(router).await?;
    let rule = rules_in(&lines)
        .into_iter()
        .find(|rule| rule.interface == port.as_str());
    let running = status(router)
        .await?
        .iter()
        .any(|row| row.started && row.interface == port.as_str());
    Ok((lines, rule, running))
}

/// Plans switching the capture of the interface `name` on, read back from the router's own
/// status of that interface.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for an interface the router does not list or holds no
/// rule for, [`DomainError::Validation`] for a rule that bounds the capture by neither a
/// duration nor a size (nothing is sent: a capture never runs unbounded),
/// [`DomainError::ItemExists`] for a capture that already runs, and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_start(router: &RouterCtx, name: &ObjectName) -> Result<ChangeOp> {
    let port = listed(router, name, false).await?;
    let (lines, found, running) = standing(router, &port).await?;
    let held = found.ok_or(DomainError::ItemAbsent)?;
    if !held.is_bounded() {
        return Err(invalid("timeout"));
    }
    if running {
        return Err(DomainError::ItemExists);
    }
    let line = format!("monitor capture interface {port} enable");
    let mut operation = setting::plan(router, &line, Permission::Diagnostics)?;
    let own = words(&["monitor", "capture", "interface", port.as_str(), "enable"]);
    operation.verify = vec![started(&port, true)];
    operation.verify.extend(
        kept(&lines, &[own])
            .iter()
            .map(|kept_line| present(kept_line, true)),
    );
    Ok(operation)
}

/// The status read-back: the capture of `port` is `on` or off.
fn started(port: &ObjectName, on: bool) -> VerificationSpec {
    VerificationSpec::new(
        ["show", "monitor", "capture", "interface", "status"]
            .map(str::to_owned)
            .to_vec(),
        format!(
            "/monitor/capture/interface/{}/statistics/started",
            pointer::escape(port.as_str())
        ),
        json!(on),
    )
}

/// Plans stopping the capture of the interface `name` and discarding its rule and its
/// captured data (`monitor capture interface <name> reset`); every other interface's rule
/// stays.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for an interface the router does not list, or when
/// it holds neither a rule nor a running capture (nothing is sent), and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_reset(router: &RouterCtx, name: &ObjectName) -> Result<ChangeOp> {
    let port = listed(router, name, false).await?;
    let (lines, rule, running) = standing(router, &port).await?;
    if rule.is_none() && !running {
        return Err(DomainError::ItemAbsent);
    }
    let own = words(&["monitor", "capture", "interface", port.as_str()]);
    let mut operation = setting::plan(
        router,
        &format!("monitor capture interface {port} reset"),
        Permission::Diagnostics,
    )?;
    operation.verify = vec![present(&own, false)];
    operation.verify.extend(
        setting::starting(&lines, &FAMILY)
            .filter(|line| !line.starts_with(&own))
            .map(|line| present(line, true)),
    );
    Ok(operation)
}

/// Plans testing the cable of the Ethernet port `name`, as a management change.
///
/// The test takes the port's link down, and the router does not say which port carries kcc's
/// connection, so every test needs confirmation and runs under the fail-safe timer.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a port the router does not list,
/// [`DomainError::Validation`] for an interface that is not an Ethernet port or when the
/// router's catalog lacks the command, and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names are the vocabulary the Web, CLI and MCP front ends use"
)]
pub async fn plan_cable_test(router: &RouterCtx, name: &ObjectName) -> Result<ChangeOp> {
    let port = listed(router, name, true).await?;
    let mut operation = setting::plan(
        router,
        &format!("interface {port} cable-diagnostics"),
        Permission::Diagnostics,
    )?;
    operation.risk = operation.risk.max(Risk::Management);
    Ok(operation)
}
