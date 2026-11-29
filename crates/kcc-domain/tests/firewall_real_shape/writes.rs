//! The planners and read-backs on the captured shape: every rule change addresses the
//! rule's position, and the fake router's 5.1.10 rows show it.

use kcc_domain::firewall::{
    change::{self, Plan, RuleProperty},
    model::{Action, ConfiguredRule, Protocol, Rule},
    read,
    rule_list::ListedRule,
};

use crate::support::{Fixture, PROFILES, TestResult};

/// The list the tests change.
const LIST: &str = "RealAcl";

/// The three rules the tests add, in order.
fn rules() -> [Rule; 3] {
    [
        Rule::new(Action::Permit, Protocol::Tcp, "192.0.2.10", "198.51.100.20")
            .with_destination_port(443),
        Rule::new(Action::Deny, Protocol::Udp, "192.0.2.11", "198.51.100.21")
            .with_destination_port_range(1000, 2000),
        Rule::new(
            Action::Permit,
            Protocol::Icmp,
            "192.0.2.12",
            "198.51.100.22",
        ),
    ]
}

/// Applies `plan`; the CLI lines it sent.
async fn applied(fixture: &Fixture, plan: &Plan) -> TestResult<Vec<String>> {
    let from = fixture.handle().request_log().len();
    let mut changes = fixture.changes().await?;
    drop(change::apply(&mut changes, fixture.context(), plan).await?);
    Ok(fixture
        .handle()
        .request_log()
        .get(from..)
        .ok_or("request log became shorter")?
        .iter()
        .filter_map(|request| request.command().map(str::to_owned))
        .collect())
}

/// The list as the router has it now.
async fn listed(fixture: &Fixture) -> TestResult<Vec<ListedRule>> {
    Ok(read::configured_list(fixture.context(), LIST).await?)
}

/// The identity of the rule at `position`.
async fn at(fixture: &Fixture, position: usize) -> TestResult<ConfiguredRule> {
    listed(fixture)
        .await?
        .get(position)
        .and_then(ListedRule::structured)
        .cloned()
        .ok_or_else(|| format!("no structured rule {position}").into())
}

/// Each rule as (its protocol, disabled, description, schedule), in order.
async fn state(
    fixture: &Fixture,
) -> TestResult<Vec<(Protocol, bool, Option<String>, Option<String>)>> {
    Ok(listed(fixture)
        .await?
        .iter()
        .filter_map(ListedRule::structured)
        .map(|found| {
            (
                found.rule.protocol,
                found.disabled,
                found.description.clone(),
                found.schedule.clone(),
            )
        })
        .collect())
}

/// Sets `property` on the rule at `position`; the CLI lines sent.
async fn set(
    fixture: &Fixture,
    position: usize,
    property: RuleProperty<'_>,
) -> TestResult<Vec<String>> {
    let before = at(fixture, position).await?;
    applied(
        fixture,
        &change::plan_rule_property(fixture.context(), LIST, &before, property)?,
    )
    .await
}

/// Todo 23 D23r-1: on the router's 5.1.10 shape, disable, description, schedule, move,
/// enable and removal each address the rule's position, are read back from the flat rows
/// and change that rule only.
#[tokio::test]
async fn rule_changes_address_the_position_on_the_captured_shape() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for rule in rules() {
            drop(
                applied(
                    &fixture,
                    &change::plan_add_rule(fixture.context(), LIST, &rule)?,
                )
                .await?,
            );
        }

        let disabled = set(&fixture, 1, RuleProperty::Disable(true)).await?;
        let described = set(&fixture, 1, RuleProperty::Description(Some("Rule 2"))).await?;
        let scheduled = set(&fixture, 2, RuleProperty::Schedule(Some("Schedule0"))).await?;
        let third = listed(&fixture).await?.get(2).cloned().ok_or("rule 2")?;
        let moved = applied(
            &fixture,
            &change::plan_order_rule(fixture.context(), LIST, &third, 0)?,
        )
        .await?;

        assert_eq!(disabled, [format!("access-list {LIST} rule 1 disable")]);
        assert_eq!(
            described,
            [format!("access-list {LIST} rule 1 description \"Rule 2\"")]
        );
        assert_eq!(
            scheduled,
            [format!("access-list {LIST} rule 2 schedule Schedule0")]
        );
        assert_eq!(moved, [format!("access-list {LIST} rule 2 order 0")]);
        assert_eq!(
            state(&fixture).await?,
            [
                (Protocol::Icmp, false, None, Some("Schedule0".to_owned())),
                (Protocol::Tcp, false, None, None),
                (Protocol::Udp, true, Some("Rule 2".to_owned()), None),
            ]
        );

        let enabled = set(&fixture, 2, RuleProperty::Disable(false)).await?;
        let cleared = set(&fixture, 2, RuleProperty::Description(None)).await?;
        assert_eq!(enabled, [format!("no access-list {LIST} rule 2 disable")]);
        assert_eq!(
            cleared,
            [format!("no access-list {LIST} rule 2 description")]
        );
        let [_, deny, _] = rules();
        drop(
            applied(
                &fixture,
                &change::plan_remove_rule(fixture.context(), LIST, &deny)?,
            )
            .await?,
        );
        assert_eq!(
            state(&fixture).await?,
            [
                (Protocol::Icmp, false, None, Some("Schedule0".to_owned())),
                (Protocol::Tcp, false, None, None),
            ]
        );
        let running = fixture.handle().running_config_text();
        assert!(!running.contains("deny"), "{running}");
        fixture.shutdown().await?;
    }
    Ok(())
}
