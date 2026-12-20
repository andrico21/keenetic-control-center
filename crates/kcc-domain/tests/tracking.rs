//! VRRP tracking objects: the lines sent, the class of each change, exact-spelling
//! preconditions before any request, and a read-back that fails on an unchanged router.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "policies_dns_route/fixture.rs"]
mod fixture;
#[path = "tracking/refusals.rs"]
mod refusals;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError,
    routing::tracking::{
        apply::apply,
        model::{TrackKind, VrrpTrack},
        plan,
        read::tracking,
    },
};
use serde_json::json;

use crate::support::{Fixture, TestResult};

/// A 5.2 router with the VRRP group 1 on `Bridge0`.
async fn router() -> TestResult<Fixture> {
    let fixture = fixture::spawn().await?;
    assert!(
        fixture.handle().configure("interface Bridge0 vrrp group 1"),
        "the VRRP group is accepted"
    );
    Ok(fixture)
}

/// Applies `operation` on `fixture`.
async fn run(fixture: &Fixture, operation: &ChangeOp) -> TestResult {
    let mut changes = fixture.changes().await?;
    drop(apply(&mut changes, fixture.context(), operation).await?);
    drop(changes);
    Ok(())
}

/// The command lines the router has been sent.
fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(ToOwned::to_owned))
        .collect()
}

/// Creates the object `id` on `ISP` and attaches it to the group 1 of `Bridge0`.
async fn attached(fixture: &Fixture, id: &str) -> TestResult {
    run(
        fixture,
        &plan::add_ip_routing(fixture.context(), id, "ISP").await?,
    )
    .await?;
    let row = VrrpTrack::new("Bridge0", 1, id, 10);
    run(fixture, &plan::attach(fixture.context(), &row).await?).await
}

#[tokio::test]
async fn objects_and_an_attachment_read_back_from_the_running_configuration() -> TestResult {
    let fixture = router().await?;
    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "1", "ISP").await?,
    )
    .await?;
    run(
        &fixture,
        &plan::add_list_boolean(fixture.context(), "2", "and").await?,
    )
    .await?;
    let attach = VrrpTrack::new("Bridge0", 1, "1", 20);
    run(&fixture, &plan::attach(fixture.context(), &attach).await?).await?;

    let found = tracking(fixture.context()).await?;

    let kinds: Vec<_> = found
        .objects
        .iter()
        .map(|object| {
            (
                object.id.as_str(),
                object.kind.clone(),
                object.state.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("1", TrackKind::IpRouting("ISP".to_owned()), Some("up")),
            ("2", TrackKind::ListBoolean("and".to_owned()), Some("up")),
        ]
    );
    assert_eq!(found.attachments, [attach]);
    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("vrrp group 1 track 1 decrement 20"),
        "{running}"
    );
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn the_class_of_each_change_follows_what_it_can_cut() -> TestResult {
    let fixture = router().await?;
    let context = fixture.context();
    let add = plan::add_ip_routing(context, "1", "ISP").await?;
    run(&fixture, &add).await?;
    let spare = plan::add_ip_routing(context, "2", "Bridge0").await?;
    run(&fixture, &spare).await?;
    let attach = plan::attach(context, &VrrpTrack::new("Bridge0", 1, "1", 10)).await?;
    run(&fixture, &attach).await?;

    let classes = [
        add.risk,
        plan::add_list_boolean(context, "3", "or").await?.risk,
        plan::remove(context, "2").await?.risk,
        plan::remove(context, "1").await?.risk,
        attach.risk,
        plan::detach(context, "Bridge0", 1, "1").await?.risk,
    ];

    assert_eq!(
        classes,
        [
            Risk::Write,
            Risk::Write,
            Risk::Write,
            Risk::Management,
            Risk::Management,
            Risk::Management
        ]
    );
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn removing_the_sole_object_reads_back_as_absent() -> TestResult {
    let fixture = router().await?;
    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "1", "ISP").await?,
    )
    .await?;

    run(&fixture, &plan::remove(fixture.context(), "1").await?).await?;

    assert_eq!(tracking(fixture.context()).await?.objects, []);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("track ip-routing")
    );
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn removing_an_attached_object_leaves_the_other_objects_and_attachments() -> TestResult {
    let fixture = router().await?;
    attached(&fixture, "1").await?;
    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "2", "Bridge0").await?,
    )
    .await?;
    let other = VrrpTrack::new("Bridge0", 1, "2", 5);
    run(&fixture, &plan::attach(fixture.context(), &other).await?).await?;

    run(&fixture, &plan::remove(fixture.context(), "1").await?).await?;

    let found = tracking(fixture.context()).await?;
    let ids: Vec<_> = found
        .objects
        .iter()
        .map(|object| object.id.as_str())
        .collect();
    assert_eq!(ids, ["2"]);
    assert!(found.attachments.contains(&other));
    assert_eq!(found.groups, [("Bridge0".to_owned(), 1)]);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_detach_takes_the_named_attachment_and_no_neighbour() -> TestResult {
    let fixture = router().await?;
    attached(&fixture, "1").await?;
    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "2", "Bridge0").await?,
    )
    .await?;
    let other = VrrpTrack::new("Bridge0", 1, "2", 5);
    run(&fixture, &plan::attach(fixture.context(), &other).await?).await?;

    run(
        &fixture,
        &plan::detach(fixture.context(), "Bridge0", 1, "1").await?,
    )
    .await?;

    assert_eq!(tracking(fixture.context()).await?.attachments, [other]);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_new_decrement_replaces_the_old_one_and_the_same_is_refused() -> TestResult {
    let fixture = router().await?;
    attached(&fixture, "1").await?;
    let same = plan::attach(fixture.context(), &VrrpTrack::new("Bridge0", 1, "1", 10)).await;
    let changed = VrrpTrack::new("Bridge0", 1, "1", 30);

    run(&fixture, &plan::attach(fixture.context(), &changed).await?).await?;

    assert!(matches!(same, Err(DomainError::ItemExists)), "{same:?}");
    assert_eq!(tracking(fixture.context()).await?.attachments, [changed]);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_router_that_keeps_its_old_state_fails_every_read_back() -> TestResult {
    let tree = json!({"1": {"ip-routing": {"interface": "ISP"}}});
    let interfaces = json!({"Bridge0": {"id": "Bridge0", "vrrp": {"group": [
        {"group": 1_u32, "track": [{"track": "1", "decrement": 10_u32}]}
    ]}}});
    let builder = fixture::builder()?
        .rc_fixture("/track", tree)
        .rc_fixture("/interface", interfaces);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let context = fixture.context();
    let operations = [
        plan::add_ip_routing(context, "2", "Bridge0").await?,
        plan::add_list_boolean(context, "3", "and").await?,
        plan::remove(context, "1").await?,
        plan::attach(context, &VrrpTrack::new("Bridge0", 1, "1", 30)).await?,
        plan::detach(context, "Bridge0", 1, "1").await?,
    ];
    let mut changes = fixture.changes().await?;

    for operation in operations {
        let outcome = apply(&mut changes, context, &operation).await;
        assert!(
            matches!(
                outcome,
                Err(DomainError::Workflow(WorkflowError::VerificationFailed {
                    field: _
                }))
            ),
            "{outcome:?}"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
