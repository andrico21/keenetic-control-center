//! The shares of the SMB server: one catalog line to add, one to remove, each read back as the row
//! it wrote with the rows beside it, named by the label the router lists.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "applications_support/expected.rs"]
mod expected;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    applications::{self, share::ShareSpec},
};
use kcc_testkit::FaultInjection;

use crate::{
    expected::expected,
    ntce_support::{held, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// A share of `place` named `label`.
fn spec(label: &str, place: &str) -> ShareSpec {
    ShareSpec::new(label.to_owned(), place.to_owned())
}

/// A share is added by one line and removed by one line; the other share stays, and removing the
/// sole share verifies although the router then reports the `cifs` node as it has it.
#[tokio::test]
async fn a_share_is_added_and_removed_by_one_line_and_the_other_share_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        for (label, place) in [("media", "volume-1:/media"), ("docs", "volume-1:/docs")] {
            let plan = applications::plan_share_add(fixture.context(), &spec(label, place)).await?;
            drop(applications::apply(&mut changes, &plan).await?);
        }
        let both = held(&fixture, "cifs share")?;

        let first = applications::plan_share_remove(fixture.context(), "media").await?;
        drop(applications::apply(&mut changes, &first).await?);
        let one = held(&fixture, "cifs share")?;
        let last = applications::plan_share_remove(fixture.context(), "docs").await?;
        drop(applications::apply(&mut changes, &last).await?);
        let none = applications::read(fixture.context()).await?;

        assert_eq!(
            both,
            [
                "cifs share media volume-1:/media",
                "cifs share docs volume-1:/docs"
            ],
            "{firmware:?}"
        );
        assert_eq!(one, ["cifs share docs volume-1:/docs"]);
        assert!(none.cifs.shares.is_empty(), "the sole share is gone");
        assert_eq!(
            sent(&fixture),
            [
                "cifs share media volume-1:/media",
                "cifs share docs volume-1:/docs",
                "no cifs share media",
                "no cifs share docs"
            ]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A share the router lists is named by the label it prints.
///
/// Another letter case, an unlisted label and a prefix are refused as absent with nothing sent,
/// and a second share with the label of one the router lists (in any letter case) is refused as
/// existing.
#[tokio::test]
async fn a_share_is_named_exactly_as_the_router_lists_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("cifs share Media volume-1:/media")
        );

        let case = applications::plan_share_remove(fixture.context(), "media").await;
        let prefix = applications::plan_share_remove(fixture.context(), "Med").await;
        let duplicate =
            applications::plan_share_add(fixture.context(), &spec("MEDIA", "volume-1:/x")).await;
        let same =
            applications::plan_share_add(fixture.context(), &spec("Media", "volume-1:/x")).await;

        assert!(matches!(case, Err(DomainError::ItemAbsent)), "{firmware:?}");
        assert!(matches!(prefix, Err(DomainError::ItemAbsent)));
        assert!(matches!(duplicate, Err(DomainError::ItemExists)));
        assert!(matches!(same, Err(DomainError::ItemExists)));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A label, a place or a description that could become a second command, or that the router's
/// grammar cannot take, is refused in the planner before any request.
#[tokio::test]
async fn a_hostile_share_is_never_sent() -> TestResult {
    let long = "x".repeat(300);
    let bad: Vec<(String, String, Option<String>)> = vec![
        ("a b".into(), "volume-1:/x".into(), None),
        ("a;reboot".into(), "volume-1:/x".into(), None),
        ("a\"b".into(), "volume-1:/x".into(), None),
        ("a|b".into(), "volume-1:/x".into(), None),
        (String::new(), "volume-1:/x".into(), None),
        (long.clone(), "volume-1:/x".into(), None),
        ("ok".into(), "volume-1".into(), None),
        ("ok".into(), ":/x".into(), None),
        ("ok".into(), "volume-1:x".into(), None),
        ("ok".into(), "volume-1:/../x".into(), None),
        ("ok".into(), "volume-1:/a/..".into(), None),
        ("ok".into(), "volume-1:/a b".into(), None),
        ("ok".into(), "volume-1:/a;b".into(), None),
        ("ok".into(), format!("volume-1:/{long}"), None),
        ("ok".into(), "volume-1:/x".into(), Some(String::new())),
        ("ok".into(), "volume-1:/x".into(), Some(long)),
        ("ok".into(), "volume-1:/x".into(), Some("a\nb".into())),
    ];
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (label, place, description) in &bad {
            let mut share = spec(label, place);
            share.description.clone_from(description);
            let outcome = applications::plan_share_add(fixture.context(), &share).await;
            assert!(
                outcome.is_err(),
                "{firmware:?}: {label:?} {place:?} {description:?}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A description is free text: it is sent quoted, keeps its spaces, and a share whose
/// description is set again to the same text verifies (the quoted words compare to the printed
/// ones).
#[tokio::test]
async fn a_description_keeps_its_words_and_the_quoted_line_reads_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let mut share = spec("media", "volume-1:/media");
        share.description = Some("Family photos and videos".to_owned());

        let plan = applications::plan_share_add(fixture.context(), &share).await?;
        drop(applications::apply(&mut changes, &plan).await?);
        let state = applications::read(fixture.context()).await?;

        assert_eq!(
            state
                .cifs
                .shares
                .first()
                .and_then(|found| found.description.as_deref()),
            Some("Family photos and videos"),
            "{firmware:?}"
        );
        assert_eq!(
            sent(&fixture),
            ["cifs share media volume-1:/media \"Family photos and videos\""]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A share added while the server lets connections in without checking rights is open to the
/// network at once: a management change. Otherwise it is an ordinary write, and its removal
/// always is.
#[tokio::test]
async fn a_share_of_a_permissive_server_is_a_management_change() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let calm =
            applications::plan_share_add(fixture.context(), &spec("one", "volume-1:/one")).await?;
        assert!(fixture.handle().configure("cifs permissive"));
        assert!(fixture.handle().configure("cifs share two volume-1:/two"));
        let open =
            applications::plan_share_add(fixture.context(), &spec("one", "volume-1:/one")).await?;
        let removal = applications::plan_share_remove(fixture.context(), "two").await?;

        assert_eq!(calm.risk, Risk::Write, "{firmware:?}");
        assert_eq!(open.risk, Risk::Management);
        assert_eq!(removal.risk, Risk::Write);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The plan reads back its own line and the other shares and flags still configured.
///
/// A router that drops the neighbour with the change, or that acknowledges the line and keeps the
/// old state, fails the read-back.
#[tokio::test]
async fn a_share_reads_back_its_line_and_the_rows_beside_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("cifs share docs volume-1:/docs"));
        assert!(fixture.handle().configure("cifs automount"));

        let plan =
            applications::plan_share_add(fixture.context(), &spec("new", "volume-1:/new")).await?;
        let removal = applications::plan_share_remove(fixture.context(), "docs").await?;

        let add = applications::change_request(&plan)?;
        let remove = applications::change_request(&removal)?;
        assert_eq!(
            expected(&add.verify, true),
            [
                "cifs share new volume-1:/new",
                "cifs share docs volume-1:/docs",
                "cifs automount"
            ],
            "{firmware:?}"
        );
        assert_eq!(expected(&remove.verify, false), ["cifs share docs"]);
        assert_eq!(expected(&remove.verify, true), ["cifs automount"]);

        let blind = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let mut changes = blind.changes().await?;
        let lied =
            applications::plan_share_add(blind.context(), &spec("new", "volume-1:/new")).await?;
        let outcome = applications::apply(&mut changes, &lied).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        blind.shutdown().await?;
        fixture.shutdown().await?;
    }
    Ok(())
}
