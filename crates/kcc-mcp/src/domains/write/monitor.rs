//! `kcc_monitor_write`: the capture rule of an interface, its start and reset, and the cable
//! test of an Ethernet port.
//!
//! The catalog classes the capture commands destructive and the cable test takes a port's
//! link down: these operations keep the permission and risk of the monitor domain, which is
//! why they are a tool of their own and not operations of the diagnostics job tool, whose
//! jobs stay reads.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    monitor::{
        self, plan,
        spec::{RawRule, RuleSpec},
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{apply_cli, check_op, object, open, text};
use crate::{KccMcp, McpFailure, domains::table::Area, support::route::parse};

/// Capture and cable-test write operations.
pub(super) const OPS: &[&str] = &["rule", "start", "reset", "cable_test"];

/// Arguments of `kcc_monitor_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct MonitorInput {
    /// Router profile id.
    host: String,
    /// Write operation: `rule` sets the capture rule of the interface without starting it,
    /// `start` starts the capture (refused while the rule has neither `timeout_ms` nor
    /// `capture_kb`), `reset` stops the capture and discards its rule and data, `cable_test`
    /// tests an Ethernet port's cable.
    op: String,
    /// Confirms the operation: a capture writes to the router's storage, and a cable test
    /// takes the port's link down.
    #[serde(default)]
    confirm: bool,
    /// The interface, spelled as the router lists it; the Ethernet port for `cable_test`.
    name: String,
    /// `in`, `out` or `both`, for `rule`.
    #[serde(default)]
    direction: Option<String>,
    /// Capture buffer in kilobytes, for `rule`.
    #[serde(default)]
    buffer_kb: Option<u32>,
    /// Most data one capture writes, in kilobytes, for `rule`.
    #[serde(default)]
    capture_kb: Option<u32>,
    /// How long one capture runs, in milliseconds (at most an hour), for `rule`.
    #[serde(default)]
    timeout_ms: Option<u32>,
    /// Largest frame kept, in bytes (64 to 65535), for `rule`.
    #[serde(default)]
    max_frame_bytes: Option<u32>,
    /// Packet filter program, for `rule`.
    #[serde(default)]
    filter: Option<String>,
    /// Listen in promiscuous mode, for `rule`.
    #[serde(default)]
    promiscuous: bool,
    /// Listen in monitor mode, for `rule`.
    #[serde(default)]
    monitor_mode: bool,
}

impl MonitorInput {
    /// The rule the call describes, every field validated by the domain.
    ///
    /// # Errors
    ///
    /// The domain's refusal for a field outside its bound.
    fn spec(&self) -> Result<RuleSpec, DomainError> {
        let number = |value: Option<u32>| value.map(|found| found.to_string());
        let (buffer, capture, timeout, frame) = (
            number(self.buffer_kb),
            number(self.capture_kb),
            number(self.timeout_ms),
            number(self.max_frame_bytes),
        );
        RuleSpec::parse(&RawRule {
            direction: self.direction.as_deref(),
            buffer_kb: buffer.as_deref(),
            capture_kb: capture.as_deref(),
            timeout_ms: timeout.as_deref(),
            frame_bytes: frame.as_deref(),
            filter: self.filter.as_deref(),
            promiscuous: self.promiscuous,
            monitor_mode: self.monitor_mode,
        })
    }
}

/// Plans the operation `input` names on `interface`.
///
/// # Errors
///
/// The domain's refusal of the plan.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn planned(
    ctx: &RouterCtx,
    interface: &kcc_rci::ObjectName,
    input: &MonitorInput,
) -> Result<ChangeOp, DomainError> {
    match input.op.as_str() {
        "rule" => plan::plan_set(ctx, interface, &input.spec()?).await,
        "start" => plan::plan_start(ctx, interface).await,
        "reset" => plan::plan_reset(ctx, interface).await,
        _ => plan::plan_cable_test(ctx, interface).await,
    }
}

/// Runs one capture or cable-test write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn monitor(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: MonitorInput = parse(arguments)?;
    check_op(OPS, &input.op)?;
    let interface = object(Some(text(Some(&input.name))?))?;
    for text_field in [&input.filter, &input.direction].into_iter().flatten() {
        let _checked: &str = text(Some(text_field))?;
    }
    let opened = open(
        server,
        Area::Monitor,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let planning = planned(&opened.2, &interface, &input).await;
    let confirm = input.confirm;
    apply_cli(
        server,
        &opened,
        (planning, confirm, |operation: &ChangeOp| {
            Ok(monitor::change_request(operation, interface.as_str()))
        }),
    )
    .await
}
