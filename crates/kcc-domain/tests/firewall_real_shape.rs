//! Firewall access lists in the shapes KN-1811 on 5.1.10 gives (synthetic values): the flat
//! `show rc access-list` rows, the running configuration's rule property lines and the
//! list's `auto-delete`; the earlier forms still read; the planners and read-backs address
//! the rule's position and never report a change the router did not make.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

#[path = "firewall_real_shape/errors.rs"]
mod errors;
#[path = "firewall_real_shape/preflight.rs"]
mod preflight;
#[path = "firewall_real_shape/probes.rs"]
mod probes;
#[path = "firewall_real_shape/unplaced.rs"]
mod unplaced;
#[path = "firewall_real_shape/writes.rs"]
mod writes;

use kcc_domain::firewall::{
    lists::{AccessList, ListEntry},
    read,
};
use kcc_testkit::{
    FakeRouter, FakeRouterBuilder, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show rc access-list` fixture.
const FIXTURE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-access-list.json");

/// A running configuration with the access lists of [`FIXTURE`] in the captured lines.
const RUNNING: &str = "access-list acl-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443
 permit description Rule-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.11 255.255.255.255 port range 1000 2000
 permit disable
 permit description \"Rule 2\"
 permit icmp 198.51.100.0 255.255.255.0 0.0.0.0 0.0.0.0
 permit disable
 auto-delete
!
access-list acl-2
 permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255
 permit description Rule-3
 permit ip 0.0.0.0 0.0.0.0 192.0.2.0 255.255.255.0
 permit description Rule-4
 auto-delete
!
";

/// The rows of [`FIXTURE`].
pub(crate) fn rows() -> TestResult<Value> {
    let parsed: Value = serde_json::from_str(FIXTURE)?;
    parsed
        .get("access-list")
        .cloned()
        .ok_or_else(|| "the fixture has no access-list".into())
}

/// KN-1811 on `firmware` with `change` applied to its builder.
pub(crate) async fn over<F>(firmware: Firmware, change: F) -> TestResult<Fixture>
where
    F: FnOnce(FakeRouterBuilder) -> FakeRouterBuilder,
{
    Fixture::spawn_builder(
        change(FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)),
        None,
    )
    .await
}

/// The rule texts, disabled flags and descriptions of `list`.
fn shown(list: &AccessList) -> Vec<(String, bool, Option<&str>)> {
    list.entries()
        .iter()
        .map(|entry| (entry.rule().text(), entry.disabled(), entry.description()))
        .collect()
}

/// Todo 23 D23r-1: the running configuration of 5.1.10 gives one entry per rule, in order,
/// with its `disable` and `description` lines as its properties and `auto-delete` as the
/// list's.
#[tokio::test]
async fn the_captured_running_configuration_reads_one_entry_per_rule() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().config_answers_text("running-config.txt", RUNNING);
        let fixture = over(firmware, |builder| builder.faults(faults)).await?;

        let firewall = read::firewall(fixture.context()).await?;

        let first = firewall.list("acl-1").ok_or("acl-1")?;
        assert_eq!(
            shown(first),
            [
                (
                    "permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443".to_owned(),
                    false,
                    Some("Rule-1")
                ),
                (
                    "permit tcp 0.0.0.0 0.0.0.0 192.0.2.11 255.255.255.255 port range 1000 2000"
                        .to_owned(),
                    true,
                    Some("Rule 2")
                ),
                (
                    "permit icmp 198.51.100.0 255.255.255.0 0.0.0.0 0.0.0.0".to_owned(),
                    true,
                    None
                ),
            ]
        );
        assert!(first.auto_delete());
        let positions: Vec<usize> = first.entries().iter().map(ListEntry::index).collect();
        assert_eq!(positions, [0, 1, 2]);
        let identity = first
            .entry(2)
            .and_then(ListEntry::configured)
            .ok_or("rule 2 identity")?;
        assert_eq!(
            (
                identity.index,
                identity.disabled,
                identity.description.as_deref()
            ),
            (2, true, None)
        );
        let second = firewall.list("acl-2").ok_or("acl-2")?;
        let described: Vec<_> = shown(second)
            .into_iter()
            .map(|(_, off, text)| (off, text))
            .collect();
        assert_eq!(
            described,
            [(false, Some("Rule-3")), (false, Some("Rule-4"))]
        );
        assert!(second.auto_delete());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 23 D23r-1: the earlier running configuration, properties as `rule <index> ...`
/// lines, still reads.
#[tokio::test]
async fn the_earlier_running_configuration_still_reads() -> TestResult {
    let earlier = "access-list WebAcl
    permit tcp 192.0.2.10 255.255.255.255 198.51.100.20 255.255.255.255 port eq 443
    deny udp 192.0.2.0 255.255.255.0 203.0.113.5 255.255.255.255
    rule 1 disable
    rule 1 schedule Schedule0
    rule 0 description web
!
";
    for firmware in PROFILES {
        let faults = FaultInjection::default().config_answers_text("running-config.txt", earlier);
        let fixture = over(firmware, |builder| builder.faults(faults)).await?;

        let firewall = read::firewall(fixture.context()).await?;

        let list = firewall.list("WebAcl").ok_or("WebAcl")?;
        let properties: Vec<_> = list
            .entries()
            .iter()
            .map(|entry| (entry.disabled(), entry.description(), entry.schedule()))
            .collect();
        assert_eq!(
            properties,
            [(false, Some("web"), None), (true, None, Some("Schedule0"))]
        );
        assert!(!list.auto_delete());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 23 D23r-1: the flat `show rc access-list` rows give each list's rules at their
/// positions, with `disable` and `description`; the `auto-delete` row is no rule.
#[tokio::test]
async fn the_captured_rows_read_one_rule_each_at_its_position() -> TestResult {
    for firmware in PROFILES {
        let answer = rows()?;
        let fixture = over(firmware, |builder| {
            builder.rc_fixture("/access-list", answer)
        })
        .await?;

        let first = read::configured_list(fixture.context(), "acl-1").await?;
        let second = read::configured_list(fixture.context(), "acl-2").await?;
        let absent = read::configured_list(fixture.context(), "acl-9").await?;

        let identities: Vec<_> = first
            .iter()
            .map(|rule| {
                rule.structured().map(|found| {
                    (
                        rule.index(),
                        found.index,
                        found.disabled,
                        found.description.clone(),
                    )
                })
            })
            .collect();
        assert_eq!(
            identities,
            [
                Some((0, 0, false, Some("Rule-1".to_owned()))),
                Some((1, 1, true, Some("Rule-2".to_owned()))),
                Some((2, 2, true, None)),
            ]
        );
        let ranged = first
            .get(1)
            .and_then(|rule| rule.structured())
            .ok_or("rule 1")?;
        assert_eq!(
            (
                ranged.rule.destination_port,
                ranged.rule.destination_end_port
            ),
            (Some(1000), Some(2000))
        );
        assert_eq!(
            first.first().map(|rule| rule.words().join(" ")),
            Some("permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443".to_owned())
        );
        let described: Vec<_> = second
            .iter()
            .filter_map(|rule| rule.structured().map(|found| found.description.clone()))
            .collect();
        assert_eq!(
            described,
            [Some("Rule-3".to_owned()), Some("Rule-4".to_owned())]
        );
        // A position counts within its own list: the second list starts at 0 again.
        let positions: Vec<_> = second
            .iter()
            .map(|rule| (rule.index(), rule.structured().map(|found| found.index)))
            .collect();
        assert_eq!(positions, [(0, Some(0)), (1, Some(1))]);
        assert_eq!(absent, []);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 23 D23r-1: the earlier `show rc access-list` object, keyed by list name with
/// `command` rows, still reads.
#[tokio::test]
async fn the_earlier_rows_still_read() -> TestResult {
    let earlier = json!({"WebAcl": [
        {"command": ["permit", "tcp", "192.0.2.10", "255.255.255.255", "198.51.100.20", "255.255.255.255"]},
        {"command": ["rule", "0", "disable"]},
        {"command": ["rule", "0", "description", "web"]},
    ]});
    for firmware in PROFILES {
        let fixture = over(firmware, |builder| {
            builder.rc_fixture("/access-list", earlier.clone())
        })
        .await?;

        let listed = read::configured_list(fixture.context(), "WebAcl").await?;

        let found = listed
            .first()
            .and_then(|rule| rule.structured())
            .ok_or("rule 0")?;
        assert_eq!(
            (listed.len(), found.disabled, found.description.as_deref()),
            (1, true, Some("web"))
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
