//! The preflight of a property change: a rule no longer at the position it was read at is
//! refused before anything is sent.

use kcc_domain::{
    DomainError,
    firewall::{
        change::{self, RuleProperty},
        read,
    },
};
use serde_json::json;

use crate::{
    over,
    support::{PROFILES, TestResult},
};

/// The list the test changes.
const LIST: &str = "acl-1";

/// The 5.1.10 row of a rule to `destination`, numbered `id`.
fn row(id: &str, destination: &str) -> serde_json::Value {
    json!({"acl": LIST, "index": id, "action": "permit", "protocol": "udp",
        "source": "192.0.2.11", "source-mask": "255.255.255.255",
        "destination": destination, "destination-mask": "255.255.255.255"})
}

/// Todo 23 D23r-1: a property change planned from one read is refused, with nothing sent,
/// when the router now has another rule at that position.
#[tokio::test]
async fn a_change_to_a_rule_that_moved_away_is_refused_before_it_is_sent() -> TestResult {
    let first = row("00000000000000000000000000000e01", "198.51.100.21");
    let second = row("00000000000000000000000000000e02", "198.51.100.22");
    for firmware in PROFILES {
        let rows = json!([first.clone(), second.clone()]);
        let planned_on = over(firmware, |builder| builder.rc_fixture("/access-list", rows)).await?;
        let before = read::configured_list(planned_on.context(), LIST).await?;
        let identity = before
            .first()
            .and_then(|rule| rule.structured())
            .ok_or("rule 0")?;
        let plan = change::plan_rule_property(
            planned_on.context(),
            LIST,
            identity,
            RuleProperty::Disable(true),
        )?;
        planned_on.shutdown().await?;

        let swapped = json!([second.clone(), first.clone()]);
        let fixture = over(firmware, |builder| {
            builder.rc_fixture("/access-list", swapped)
        })
        .await?;
        let from = fixture.handle().request_log().len();
        let mut changes = fixture.changes().await?;
        let outcome = change::apply(&mut changes, fixture.context(), &plan).await;
        drop(changes);
        let sent: Vec<String> = fixture
            .handle()
            .request_log()
            .get(from..)
            .ok_or("request log became shorter")?
            .iter()
            .filter_map(|request| request.command().map(str::to_owned))
            .filter(|command| command.contains("access-list") && !command.starts_with("show"))
            .collect();
        fixture.shutdown().await?;
        assert!(
            matches!(outcome, Err(DomainError::FirewallRuleAbsent)),
            "{outcome:?}"
        );
        assert_eq!(sent, Vec::<String>::new());
    }
    Ok(())
}
