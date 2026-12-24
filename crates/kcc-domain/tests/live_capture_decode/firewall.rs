//! The capture's firewall access lists, read by the page and by the planners.

use kcc_domain::{RouterCtx, firewall};
use serde_json::Value;

use crate::{capture::TestResult, decodes_text};

/// Todo 23 D23r-1: the captured access lists read one rule per rule row.
///
/// The running configuration (the Web page), `show rc` (the planners) and the raw rows
/// agree on the rules, their positions, the disabled and described ones and the lists'
/// `auto-delete`. Only counts leave the test.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_firewall_access_lists() -> TestResult {
    decodes_text(async |router: &RouterCtx| -> TestResult<usize> {
        let raw = firewall::read::access_lists(router).await?;
        let rows = raw.as_array().ok_or("show rc access-list is not a list")?;
        let count = |wanted: fn(&Value) -> bool| rows.iter().filter(|row| wanted(row)).count();
        let rule_rows = count(|row| row.get("action").is_some());
        let raw_disabled = count(|row| row.get("disable") == Some(&Value::Bool(true)));
        let raw_described = count(|row| {
            row.get("description")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        });
        let raw_closed = count(|row| row.get("auto-delete").is_some());
        let shown = firewall::read::firewall(router).await?;
        let (mut rules, mut disabled, mut described, mut mismatched) = (0, 0, 0, 0);
        for list in shown.lists() {
            let planned = firewall::read::configured_list(router, list.name()).await?;
            mismatched += list.entries().len().abs_diff(planned.len());
            for (position, (entry, rule)) in list.entries().iter().zip(&planned).enumerate() {
                rules += 1;
                // Each read counts the rule's position within its own list.
                let indexes = (
                    entry.index(),
                    rule.index(),
                    rule.structured().map_or(position, |found| found.index),
                );
                if indexes != (position, position, position) {
                    mismatched += 1;
                }
                disabled += usize::from(entry.disabled());
                described += usize::from(entry.description().is_some_and(|text| !text.is_empty()));
                let properties = rule.structured().map(|found| {
                    (found.disabled, found.description.as_deref(), found.schedule.as_deref())
                });
                let on_page = (entry.disabled(), entry.description(), entry.schedule());
                if entry.rule().words() != rule.words()
                    || properties.is_some_and(|found| found != on_page)
                {
                    mismatched += 1;
                }
            }
        }
        let closed = shown.lists().iter().filter(|list| list.auto_delete()).count();
        let lists = shown.lists().len();
        tracing::info!(lists, rules, disabled, described, closed, mismatched, "captured access lists");
        let agree = rules == rule_rows
            && disabled == raw_disabled
            && described == raw_described
            && closed == raw_closed
            && mismatched == 0;
        if rules > 0 && agree {
            Ok(rules)
        } else {
            Err(format!(
                "access lists: {lists} lists, {rules}/{rule_rows} rules, {disabled}/{raw_disabled} disabled, \
                 {described}/{raw_described} described, {closed}/{raw_closed} auto-delete, {mismatched} mismatched"
            )
            .into())
        }
    })
    .await
}
