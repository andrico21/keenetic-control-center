//! The reads of packet capture, cable diagnostics and the self-test.

use serde_json::Value;

use super::models::{CaptureRule, CaptureStatus, ReportRow, StatusRow, report_rows};
use crate::{
    DomainError, Result, RouterCtx, decode, read_show,
    system::setting::{Lines, running_lines},
};

/// The most interfaces one capture read lists.
const MAX_INTERFACES: usize = 256;

/// The capture rules of `lines`, one per interface that has a `monitor capture interface`
/// line, in the order the configuration lists them.
pub(super) fn rules_in(lines: &Lines) -> Vec<CaptureRule> {
    let mut rules: Vec<CaptureRule> = Vec::new();
    for line in lines {
        let [monitor, capture, interface, name, field, rest @ ..] = line.as_slice() else {
            continue;
        };
        if monitor != "monitor" || capture != "capture" || interface != "interface" {
            continue;
        }
        let index = rules
            .iter()
            .position(|rule| &rule.interface == name)
            .unwrap_or_else(|| {
                rules.push(CaptureRule {
                    interface: name.clone(),
                    ..CaptureRule::default()
                });
                rules.len().saturating_sub(1)
            });
        let Some(rule) = rules.get_mut(index) else {
            continue;
        };
        let value = rest.first();
        let number = || -> Option<u64> { value?.parse().ok() };
        match field.as_str() {
            "buffer-size" => rule.buffer_size_kb = number(),
            "capture-size" => rule.capture_size_kb = number(),
            "timeout" => rule.timeout_ms = number(),
            "max-frame-size" => rule.max_frame_size = number(),
            "direction" => rule.direction = value.cloned(),
            "filter" => rule.filter = value.cloned(),
            "output-directory" => rule.output_directory = value.cloned(),
            "promisc-mode" => rule.promiscuous = true,
            "rfmon-mode" => rule.monitor_mode = true,
            "enable" => rule.enabled = true,
            _ => {}
        }
    }
    rules.truncate(MAX_INTERFACES);
    rules
}

/// Reads the capture rules from the running configuration.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn rules(router: &RouterCtx) -> Result<Vec<CaptureRule>> {
    Ok(rules_in(&running_lines(router).await?))
}

/// Reads how the captures stand from `show monitor capture interface status`, one row per
/// interface the router reports.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn status(router: &RouterCtx) -> Result<Vec<CaptureStatus>> {
    let answer: Value = read_show(
        &router.client,
        &["show", "monitor", "capture", "interface", "status"],
    )
    .await?;
    let Some(interfaces) = answer.pointer("/monitor/capture/interface") else {
        return Ok(Vec::new());
    };
    interfaces
        .as_object()
        .into_iter()
        .flatten()
        .take(MAX_INTERFACES)
        .map(|(key, row)| {
            decode::value::<StatusRow>(
                router.client.log_id(),
                "show monitor capture interface status",
                row,
            )
            .map(|decoded| decoded.into_status(key))
        })
        .collect()
}

/// Reads the self-test of the router, `show self-test`, as the rows it answered.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn self_test(router: &RouterCtx) -> Result<Vec<ReportRow>> {
    let answer: Value = read_show(&router.client, &["show", "self-test"]).await?;
    Ok(report_rows(&answer))
}

/// Reads the result of the last cable test of the port `name`, `show interface
/// cable-diagnostics`, as the rows the router answered.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn cable_result(router: &RouterCtx, name: &str) -> Result<Vec<ReportRow>> {
    let path = kcc_rci::RciPath::from_segments(["show", "interface", "cable-diagnostics"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let body = router.client.show(&path, &[("name", name)]).await?;
    let answer: Value = decode::body(
        router.client.log_id(),
        "show interface cable-diagnostics",
        &body,
    )?;
    Ok(report_rows(&answer))
}
