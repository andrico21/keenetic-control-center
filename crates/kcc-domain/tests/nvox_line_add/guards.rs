//! The guards of a SIP line addition: every field is checked before anything is sent, and a line
//! somebody else owns is never removed.

use core::time::Duration;

use kcc_domain::{
    DomainError,
    nvox::{
        self,
        sip_add::{LineAddError, LineSpec},
    },
};
use kcc_testkit::FaultInjection;
use secrecy::SecretString;
use tokio::time::timeout;

use crate::{
    add, lines_of,
    nvox_support::{seeded, sent},
    spec,
    support::{PROFILES, TestResult},
};

/// Every field is validated before anything is sent: an id that exists in any letter case, an id
/// or a value that is not one plain word, a keyword the catalog lacks and a credential the
/// catalog refuses.
#[tokio::test]
async fn every_field_is_checked_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let plan = async |change: &dyn Fn(&mut LineSpec)| {
            let mut candidate = spec(false);
            change(&mut candidate);
            nvox::plan_line_add(router, &candidate).await
        };

        let exists = plan(&|candidate| candidate.id = "Line-1".to_owned()).await;
        let same = plan(&|candidate| candidate.id = "line-1".to_owned()).await;
        let empty = plan(&|candidate| candidate.id = String::new()).await;
        let spaced = plan(&|candidate| candidate.id = "line 9".to_owned()).await;
        let hostile = plan(&|candidate| candidate.id = "line-9; reboot".to_owned()).await;
        let slash = plan(&|candidate| candidate.id = "a/b".to_owned()).await;
        let long = plan(&|candidate| candidate.id = "x".repeat(33)).await;
        let login = plan(&|candidate| candidate.login = "user 9".to_owned()).await;
        let domain = plan(&|candidate| candidate.domain = "a;b".to_owned()).await;
        let proxy = plan(&|candidate| candidate.proxy = Some("a|b".to_owned())).await;
        let transport = plan(&|candidate| candidate.transport = Some("pigeon".to_owned())).await;
        let name = plan(&|candidate| candidate.name = Some("a\nb".to_owned())).await;
        let blank = plan(&|candidate| candidate.password = SecretString::from(String::new())).await;
        let wide =
            plan(&|candidate| candidate.password = SecretString::from("x".repeat(300))).await;
        let control =
            plan(&|candidate| candidate.password = SecretString::from("a\nb".to_owned())).await;

        for (what, outcome) in [("exists", &exists), ("same", &same)] {
            assert!(
                matches!(outcome, Err(DomainError::ItemExists)),
                "{firmware:?} {what}: {outcome:?}"
            );
        }
        for (what, outcome) in [
            ("empty", &empty),
            ("spaced", &spaced),
            ("hostile", &hostile),
            ("slash", &slash),
            ("long", &long),
            ("login", &login),
            ("domain", &domain),
            ("proxy", &proxy),
            ("transport", &transport),
            ("name", &name),
            ("blank", &blank),
            ("wide", &wide),
            ("control", &control),
        ] {
            assert!(outcome.is_err(), "{firmware:?} {what}: {outcome:?}");
        }
        assert_eq!(sent(&fixture), Vec::<String>::new(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A line somebody else creates under the id while the build prepares is not ours: the build is
/// refused as a conflict before a line went out, nothing is removed and nothing was sent.
#[tokio::test]
async fn a_line_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    let faults = FaultInjection::default().latency(Duration::from_millis(60));
    let fixture = seeded(PROFILES[1], faults).await?;
    let handle = fixture.handle();
    let mut changes = fixture.changes().await?;
    let wanted = spec(false);
    let meddling = async {
        timeout(
            Duration::from_secs(20),
            handle.wait_for_requests("GET", "/ci/startup-config.txt", 1),
        )
        .await?;
        assert!(handle.configure("nvox sip line-9 login user-other"));
        TestResult::Ok(())
    };

    let (outcome, meddled) = tokio::join!(
        nvox::apply_line_add(&mut changes, fixture.context(), &wanted),
        meddling
    );
    drop(changes);
    meddled?;
    let received = sent(&fixture);
    let kept = lines_of(&fixture)?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(LineAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert_eq!(received, Vec::<String>::new());
    assert_eq!(kept, ["nvox sip line-9 login user-other"]);
    Ok(())
}

/// A line that another change left holding another account, domain, proxy or transport than the
/// addition set is not removed: the outcome says it was left alone.
#[tokio::test]
async fn a_line_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "nvox sip line-9 login user-other",
        "nvox sip line-9 domain other.example.invalid",
        "nvox sip line-9 proxy other.example.invalid",
        "nvox sip line-9 transport udp",
        "nvox sip line-9 name other-name",
    ] {
        let faults = FaultInjection::default()
            .latency(Duration::from_millis(60))
            .fail_parse_matching("no nvox sip line-9 disable", 1);
        let fixture = seeded(PROFILES[1], faults).await?;
        let handle = fixture.handle();
        let mut changes = fixture.changes().await?;
        let wanted = spec(true);
        let meddling = async {
            timeout(
                Duration::from_secs(20),
                handle.wait_for_requests("GET", "/rci/show/last-change", 5),
            )
            .await?;
            assert!(handle.configure(edit));
            TestResult::Ok(())
        };

        let (outcome, meddled) = tokio::join!(
            nvox::apply_line_add(&mut changes, fixture.context(), &wanted),
            meddling
        );
        drop(changes);
        meddled?;
        let kept = lines_of(&fixture)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(LineAddError::NotOurs {
                    source: _,
                    may_be_enabled: _
                })
            ),
            "{edit}: {outcome:?}"
        );
        assert!(kept.iter().any(|line| line == edit), "{edit}: {kept:?}");
    }
    Ok(())
}

/// A router that cannot be read after the failure leaves the question open: the connection drops
/// after a line of the build, the line may be there, and nothing is asked to be removed.
#[tokio::test]
async fn an_unread_router_is_not_asked_to_remove_anything() -> TestResult {
    let faults =
        FaultInjection::default().disconnect_after_parse("nvox sip line-9 login user-9".to_owned());
    let fixture = seeded(PROFILES[1], faults).await?;

    let outcome = add(&fixture, &spec(true)).await?;
    let removals = sent(&fixture)
        .into_iter()
        .filter(|line| line.starts_with("no nvox sip"))
        .count();
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(LineAddError::Unread {
                source: _,
                may_be_enabled: false
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(removals, 0);
    Ok(())
}
