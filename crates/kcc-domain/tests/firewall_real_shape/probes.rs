//! Read-backs over a router that keeps its state (a static `show rc access-list`): each
//! change the router did not make fails its verification instead of reporting success.

use kcc_domain::{
    DomainError,
    firewall::{
        change::{self, Plan, RuleProperty},
        model::{Action, Protocol, Rule},
        read,
        rule_list::ListedRule,
    },
};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::{
    over,
    support::{Fixture, PROFILES, TestResult},
};

/// The list the probes change.
const LIST: &str = "acl-1";

/// Rule A, as kcc plans it.
fn rule_a() -> Rule {
    Rule::new(Action::Permit, Protocol::Tcp, "192.0.2.10", "198.51.100.20")
        .with_destination_port(443)
}

/// The 5.1.10 row of rule A with the `extra` members.
fn row_a(extra: &Value) -> Value {
    merged(
        json!({"acl": LIST, "index": "00000000000000000000000000000d01", "action": "permit",
            "protocol": "tcp", "source": "192.0.2.10", "source-mask": "255.255.255.255",
            "destination": "198.51.100.20", "destination-mask": "255.255.255.255",
            "dst-port-operator": "eq", "destination-port": "443"}),
        extra,
    )
}

/// The 5.1.10 row of rule B with the `extra` members.
fn row_b(extra: &Value) -> Value {
    merged(
        json!({"acl": LIST, "index": "00000000000000000000000000000d02", "action": "permit",
            "protocol": "udp", "source": "192.0.2.11", "source-mask": "255.255.255.255",
            "destination": "198.51.100.21", "destination-mask": "255.255.255.255"}),
        extra,
    )
}

/// `row` with the members of `extra` added.
fn merged(mut row: Value, extra: &Value) -> Value {
    if let (Some(fields), Some(added)) = (row.as_object_mut(), extra.as_object()) {
        fields.extend(added.clone());
    }
    row
}

/// A router whose `show rc access-list` stays `rows`, while its running configuration
/// holds rules A and B, so only kcc's own read-back of the rows can catch an ignored write.
async fn keeping(firmware: Firmware, rows: Value) -> TestResult<Fixture> {
    let fixture = over(firmware, |builder| builder.rc_fixture("/access-list", rows)).await?;
    for rule in [
        "permit tcp 192.0.2.10 255.255.255.255 198.51.100.20 255.255.255.255 port eq 443",
        "permit udp 192.0.2.11 255.255.255.255 198.51.100.21 255.255.255.255",
    ] {
        drop(
            fixture
                .context()
                .client
                .parse(&format!("access-list {LIST} {rule}"))
                .await?,
        );
    }
    Ok(fixture)
}

/// The rule at `position` as the router lists it.
async fn listed(fixture: &Fixture, position: usize) -> TestResult<ListedRule> {
    read::configured_list(fixture.context(), LIST)
        .await?
        .get(position)
        .cloned()
        .ok_or_else(|| format!("no rule {position}").into())
}

/// Plans `property` on the rule at `position`.
async fn property(
    fixture: &Fixture,
    position: usize,
    property: RuleProperty<'_>,
) -> TestResult<Plan> {
    let before = listed(fixture, position).await?;
    let identity = before.structured().ok_or("a structured rule")?;
    Ok(change::plan_rule_property(
        fixture.context(),
        LIST,
        identity,
        property,
    )?)
}

/// Applies `plan`, which must fail its read-back.
async fn refused(fixture: Fixture, plan: &Plan) -> TestResult {
    let mut changes = fixture.changes().await?;
    let outcome = change::apply(&mut changes, fixture.context(), plan).await;
    drop(changes);
    fixture.shutdown().await?;
    assert!(
        matches!(outcome, Err(DomainError::FirewallVerificationFailed)),
        "{outcome:?}"
    );
    Ok(())
}

/// Todo 23 D23r-1: a removal is not verified while the router still lists the rule, with
/// other properties than kcc read.
#[tokio::test]
async fn a_removal_is_not_verified_while_the_rule_remains() -> TestResult {
    for firmware in PROFILES {
        let rows = json!([row_a(&json!({"description": "Rule-1", "disable": true}))]);
        let fixture = over(firmware, |builder| builder.rc_fixture("/access-list", rows)).await?;
        let plan = change::plan_remove_rule(fixture.context(), LIST, &rule_a())?;
        refused(fixture, &plan).await?;
    }
    Ok(())
}

/// Todo 23 D23r-1: a disable is not verified while the rule stays enabled (while only
/// another rule is disabled), nor an enable while it stays disabled.
#[tokio::test]
async fn a_switch_is_not_verified_while_the_rule_keeps_its_state() -> TestResult {
    for firmware in PROFILES {
        for (rows, wanted) in [
            (
                json!([row_a(&json!({})), row_b(&json!({"disable": true}))]),
                RuleProperty::Disable(true),
            ),
            (
                json!([row_a(&json!({"disable": true})), row_b(&json!({}))]),
                RuleProperty::Disable(false),
            ),
        ] {
            let fixture = keeping(firmware, rows).await?;
            let plan = property(&fixture, 0, wanted).await?;
            refused(fixture, &plan).await?;
        }
    }
    Ok(())
}

/// Todo 23 D23r-1: a description is not verified by another rule's text, and a cleared
/// description not while the rule keeps it.
#[tokio::test]
async fn a_description_is_verified_on_its_own_rule_only() -> TestResult {
    for firmware in PROFILES {
        for (rows, wanted) in [
            (
                json!([row_a(&json!({})), row_b(&json!({"description": "Rule-9"}))]),
                RuleProperty::Description(Some("Rule-9")),
            ),
            (
                json!([row_a(&json!({"description": "Rule-1"})), row_b(&json!({}))]),
                RuleProperty::Description(None),
            ),
        ] {
            let fixture = keeping(firmware, rows).await?;
            let plan = property(&fixture, 0, wanted).await?;
            refused(fixture, &plan).await?;
        }
    }
    Ok(())
}

/// Todo 23 D23r-1: a schedule is not verified while the rule keeps its schedule.
///
/// A set is not verified while only another rule has that schedule, a clear not while the
/// rule keeps one; a set is verified when the rule itself carries it.
#[tokio::test]
async fn a_schedule_is_not_verified_while_the_rule_keeps_its_schedule() -> TestResult {
    let set = json!({"schedule": "Schedule0"});
    for firmware in PROFILES {
        for (rows, wanted) in [
            (
                json!([row_a(&json!({})), row_b(&set)]),
                RuleProperty::Schedule(Some("Schedule0")),
            ),
            (
                json!([row_a(&set), row_b(&json!({}))]),
                RuleProperty::Schedule(None),
            ),
        ] {
            let fixture = keeping(firmware, rows).await?;
            let plan = property(&fixture, 0, wanted).await?;
            refused(fixture, &plan).await?;
        }
        let fixture = keeping(firmware, json!([row_a(&set), row_b(&json!({}))])).await?;
        let plan = property(&fixture, 0, RuleProperty::Schedule(Some("Schedule0"))).await?;
        let mut changes = fixture.changes().await?;
        let outcome = change::apply(&mut changes, fixture.context(), &plan).await;
        drop(changes);
        fixture.shutdown().await?;
        assert!(outcome.is_ok(), "{outcome:?}");
    }
    Ok(())
}

/// Todo 23 D23r-1: a move is not verified while the rule stays where it was.
#[tokio::test]
async fn a_move_is_not_verified_while_the_rule_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = keeping(firmware, json!([row_a(&json!({})), row_b(&json!({}))])).await?;
        let second = listed(&fixture, 1).await?;
        let plan = change::plan_order_rule(fixture.context(), LIST, &second, 0)?;
        refused(fixture, &plan).await?;
    }
    Ok(())
}
