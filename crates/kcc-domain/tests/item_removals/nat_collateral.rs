//! A port-forward removal never removes another forward, and is never reported done when it
//! did.
//!
//! A row whose words extend the target's, or a second row with the target's words, refuses the
//! removal before anything is sent. A router that removes more than the line names fails the
//! read-back. The sweep over many forms is in `nat_sweep`.

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    DomainError,
    nat::{
        change,
        model::{PortForward, Protocol},
        read,
    },
};
use kcc_testkit::FaultInjection;

use super::removals;
use crate::support::{Fixture, PROFILES, TestResult};

/// The forward `tcp ISP 8080 192.0.2.5` and the same one with the translated port 80, whose
/// words extend the first one's.
fn pair() -> (PortForward, PortForward) {
    let shorter = PortForward::to_address(Protocol::Tcp, "ISP", 8080, "192.0.2.5");
    let longer = shorter.clone().with_to_port(80);
    (shorter, longer)
}

/// The words of every forward the router lists, one text per row, in the router's order.
pub(crate) async fn listed_words(fixture: &Fixture) -> TestResult<Vec<String>> {
    Ok(read::running_forwards(fixture.context())
        .await?
        .iter()
        .map(|row| row.words().join(" "))
        .collect())
}

/// Adds `rule` through the domain's planner and apply.
async fn add(fixture: &Fixture, changes: &mut ChangeSet, rule: &PortForward) -> TestResult {
    let plan = change::plan_add_forward(fixture.context(), rule)?;
    drop(change::apply(changes, fixture.context(), &plan).await?);
    Ok(())
}

/// Removes `rule` through the domain's planner and apply, and returns the outcome.
pub(crate) async fn remove(
    fixture: &Fixture,
    changes: &mut ChangeSet,
    rule: &PortForward,
) -> TestResult<kcc_domain::Result<()>> {
    let plan = change::plan_remove_forward(fixture.context(), rule)?;
    Ok(change::apply(changes, fixture.context(), &plan)
        .await
        .map(drop))
}

/// Todo 36 (NAT-1): the removal of a forward that another listed forward extends is
/// refused as ambiguous and sends nothing; both rows stay.
#[tokio::test]
async fn a_forward_that_a_longer_row_extends_is_refused_with_nothing_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let (shorter, longer) = pair();
        add(&fixture, &mut changes, &shorter).await?;
        add(&fixture, &mut changes, &longer).await?;

        let refused = remove(&fixture, &mut changes, &shorter).await?;

        assert!(
            matches!(refused, Err(DomainError::ItemAmbiguous)),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        assert_eq!(
            listed_words(&fixture).await?,
            ["tcp ISP 8080 192.0.2.5", "tcp ISP 8080 192.0.2.5 80"]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36 (NAT-1): the longer of the two is removed by the line of its whole row and the
/// shorter stays.
///
/// The shorter then has no longer sibling and is removed by its own line.
#[tokio::test]
async fn the_longer_forward_is_removed_and_the_shorter_one_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let (shorter, longer) = pair();
        add(&fixture, &mut changes, &shorter).await?;
        add(&fixture, &mut changes, &longer).await?;

        remove(&fixture, &mut changes, &longer).await??;

        assert_eq!(listed_words(&fixture).await?, ["tcp ISP 8080 192.0.2.5"]);
        remove(&fixture, &mut changes, &shorter).await??;
        assert_eq!(listed_words(&fixture).await?, Vec::<String>::new());
        assert_eq!(
            removals(&fixture),
            [
                "no ip static tcp ISP 8080 192.0.2.5 80",
                "no ip static tcp ISP 8080 192.0.2.5"
            ],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36 (NAT-1): two rows with the words of the target name no one row.
///
/// They differ only by the router's note. The removal is refused and sends nothing.
#[tokio::test]
async fn two_rows_with_the_words_of_the_target_are_ambiguous() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "ip static tcp ISP 8080 192.0.2.5",
            "ip static tcp ISP 8080 192.0.2.5 text-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        let refused = remove(&fixture, &mut changes, &pair().0).await?;

        assert!(
            matches!(refused, Err(DomainError::ItemAmbiguous)),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        assert_eq!(listed_words(&fixture).await?.len(), 2);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36 (NAT-1): a router whose one removal clears every forward fails the read-back.
///
/// Whether NDMS removes by prefix or more broadly is not known. No listed row extended the
/// target's words before the line was sent, and the removal is not reported done.
#[tokio::test]
async fn a_removal_that_clears_other_forwards_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().forward_wipe_on_remove(true);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let mut changes = fixture.changes().await?;
        let (named, _longer) = pair();
        let neighbour = PortForward::to_address(Protocol::Udp, "ISP", 5000, "192.0.2.6");
        add(&fixture, &mut changes, &named).await?;
        add(&fixture, &mut changes, &neighbour).await?;

        let outcome = remove(&fixture, &mut changes, &named).await?;

        assert!(
            matches!(
                outcome,
                Err(DomainError::Workflow(WorkflowError::VerificationFailed {
                    field: _
                }))
            ),
            "{firmware:?}: {outcome:?}"
        );
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("udp ISP 5000"),
            "the router did clear the neighbour"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36 (NAT-1): a removal whose target row is absent is refused as absent while a longer
/// row with the target's leading words is listed.
///
/// A router that removes by prefix would take the longer row with a `no` line naming the
/// absent one, so nothing is sent and the longer row stays.
#[tokio::test]
async fn an_absent_forward_that_a_longer_row_extends_is_refused_with_nothing_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip static tcp ISP 8080 192.0.2.5 80"),
            "{firmware:?}"
        );
        let mut changes = fixture.changes().await?;

        let refused = remove(&fixture, &mut changes, &pair().0).await?;

        assert!(
            matches!(refused, Err(DomainError::NatEntryAbsent)),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        assert_eq!(listed_words(&fixture).await?, ["tcp ISP 8080 192.0.2.5 80"]);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
