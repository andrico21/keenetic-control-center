//! The read-backs of an edit and of the removals: a router that drops or changes another row
//! while it makes the change fails it, and a removal names the row it matched.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    ntce::{keyword, keyword::profile::ProfileEdit},
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, seed, sent},
    router::{behind_vlans, seed_references, with_filter},
    support::{Fixture, TestResult},
};

/// A router holding two profiles, `profile-1` and `profile-2`, neither assigned.
async fn profiles() -> TestResult<Fixture> {
    let fixture = with_filter(FaultInjection::default()).await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &[
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter profile profile-2 object-group words-2",
        ],
    );
    Ok(fixture)
}

/// The address `02:00:00:00:52:<tail>`, built at run time.
fn client(tail: &str) -> String {
    format!("02:00:00:00:52:{tail}")
}

/// Whether applying `plan` fails its read-back.
async fn fails_read_back(fixture: &Fixture, plan: &kcc_domain::ChangeOp) -> TestResult<bool> {
    let mut changes = fixture.changes().await?;
    let outcome = keyword::apply(&mut changes, plan).await;
    drop(changes);
    Ok(matches!(
        outcome,
        Err(WorkflowError::VerificationFailed { field: _ })
    ))
}

/// An edit fails when the router drops, or changes, another profile while it makes the change.
#[tokio::test]
async fn an_edit_that_costs_a_neighbour_profile_fails_its_read_back() -> TestResult {
    for meddling in [
        "no ip hotspot filter profile profile-2",
        "ip hotspot filter profile profile-2 object-group words-1",
    ] {
        let fixture = profiles().await?;
        let plan = keyword::plan_edit(
            fixture.context(),
            "profile-1",
            &ProfileEdit::Description(Some("new text".into())),
        )
        .await?;
        assert!(fixture.handle().configure(meddling), "{meddling}");
        let failed = fails_read_back(&fixture, &plan).await?;
        fixture.shutdown().await?;
        assert!(failed, "{meddling}");
    }
    Ok(())
}

/// An edit that replaces a line is read back with the old line gone.
#[tokio::test]
async fn an_edit_reads_back_the_replaced_line_gone() -> TestResult {
    use kcc_app::workflow::PresencePredicate;

    let fixture = profiles().await?;
    let plan = keyword::plan_edit(
        fixture.context(),
        "profile-1",
        &ProfileEdit::ObjectGroup(Some("words-2".into())),
    )
    .await?;
    fixture.shutdown().await?;
    let gone: Vec<String> = plan
        .verify
        .iter()
        .filter(|spec| spec.predicate == Some(PresencePredicate::ConfigCommandAbsent))
        .filter_map(|spec| spec.expected.as_array())
        .map(|words| {
            words
                .iter()
                .filter_map(|word| word.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    assert!(
        gone.contains(&"ip hotspot filter profile profile-1 object-group words-1".to_owned()),
        "{gone:?}"
    );
    Ok(())
}

/// A profile removal fails when the router takes another profile with it.
#[tokio::test]
async fn a_removal_that_costs_a_neighbour_profile_fails_its_read_back() -> TestResult {
    let fixture = profiles().await?;
    let plan = keyword::plan_remove(fixture.context(), "profile-2").await?;
    assert!(
        fixture
            .handle()
            .configure("no ip hotspot filter profile profile-1")
    );
    let failed = fails_read_back(&fixture, &plan).await?;
    fixture.shutdown().await?;
    assert!(failed);
    Ok(())
}

/// A client assignment removal fails when the router takes another client's row with it.
#[tokio::test]
async fn a_client_removal_that_costs_a_neighbour_row_fails_its_read_back() -> TestResult {
    let fixture = profiles().await?;
    let (first, second) = (client("a1"), client("b2"));
    seed(
        &fixture,
        &[
            &format!("ip hotspot filter assign host {first} profile-1"),
            &format!("ip hotspot filter assign host {second} profile-1"),
        ],
    );
    let plan = keyword::plan_remove_assign_host(fixture.context(), first.parse()?, None).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("no ip hotspot filter assign host {second}"))
    );
    let failed = fails_read_back(&fixture, &plan).await?;
    fixture.shutdown().await?;
    assert!(failed);
    Ok(())
}

/// The removal of a client's assignment names the row as the router lists it, not as it was
/// typed: the router matches the address case-sensitively, so the typed spelling removes nothing.
#[tokio::test]
async fn a_client_removal_is_sent_under_the_listed_spelling() -> TestResult {
    let fixture = profiles().await?;
    let listed = client("AA");
    seed(
        &fixture,
        &[&format!("ip hotspot filter assign host {listed} profile-1")],
    );
    let plan = keyword::plan_remove_assign_host(
        fixture.context(),
        client("aa").parse()?,
        Some("profile-1"),
    )
    .await?;
    let mut changes = fixture.changes().await?;
    let outcome = keyword::apply(&mut changes, &plan).await;
    drop(changes);
    let rows = held(&fixture, "ip hotspot filter assign")?;
    let received = sent(&fixture);
    fixture.shutdown().await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(rows, Vec::<String>::new());
    assert_eq!(
        received,
        [format!("no ip hotspot filter assign host {listed}")]
    );
    Ok(())
}

/// A segment assignment is removed only when it holds the profile the caller expects.
#[tokio::test]
async fn a_segment_removal_names_the_profile_it_expects() -> TestResult {
    let fixture = behind_vlans().await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &[
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter profile profile-2 object-group words-2",
            "ip hotspot filter assign interface Bridge0 profile-1",
        ],
    );
    let router = fixture.context();
    let bridge = "Bridge0".parse()?;
    let wrong = keyword::plan_remove_assign_interface(router, &bridge, Some("profile-2")).await;
    let right = keyword::plan_remove_assign_interface(router, &bridge, Some("profile-1")).await;
    fixture.shutdown().await?;
    assert!(matches!(wrong, Err(DomainError::ItemAbsent)), "{wrong:?}");
    assert!(right.is_ok(), "{right:?}");
    Ok(())
}
