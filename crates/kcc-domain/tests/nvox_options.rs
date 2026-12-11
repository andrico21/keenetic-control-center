//! Setting, switching and resetting the options of the telephony node: every value is bounded in
//! the domain, an item is named by its exact listed spelling, a keyword is spelled as the catalog
//! spells it, and each line is read back from the running configuration.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod nvox_support;
#[path = "nvox_options/readback.rs"]
mod readback;
mod support;
#[path = "nvox_options/values.rs"]
mod values;

use kcc_catalog::Risk;
use kcc_domain::nvox::{self, setting::Change};
use kcc_testkit::FaultInjection;

use crate::{
    nvox_support::{held, run, seeded, sent},
    support::{PROFILES, TestResult},
};

/// A number option is one line, read back, on every firmware that documents it.
#[tokio::test]
async fn an_option_is_set_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let plan = nvox::plan_option(
            fixture.context(),
            "sip-common.udp-port",
            None,
            &Change::Set(vec!["5061".to_owned()]),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        run(&mut changes, &plan).await?;

        assert_eq!(plan.risk, Risk::Write, "{firmware:?}");
        assert_eq!(
            held(&fixture, "nvox sip-common")?,
            ["nvox sip-common udp-port 5061"],
            "{firmware:?}"
        );
        assert_eq!(sent(&fixture), ["nvox sip-common udp-port 5061"]);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A switch is switched on by a set and off by a reset, each read back; the same state again is
/// refused as it is, and a reset of a switch that is off is refused as absent.
#[tokio::test]
async fn a_switch_is_switched_on_and_off() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let on = Change::Set(Vec::new());
        let before = nvox::plan_option(router, "sip.disable", Some("line-1"), &Change::Reset).await;
        let plan = nvox::plan_option(router, "sip.disable", Some("line-1"), &on).await?;
        let mut changes = fixture.changes().await?;
        run(&mut changes, &plan).await?;
        let again = nvox::plan_option(router, "sip.disable", Some("line-1"), &on).await;
        let off = nvox::plan_option(router, "sip.disable", Some("line-1"), &Change::Reset).await?;
        run(&mut changes, &off).await?;

        assert!(
            matches!(before, Err(kcc_domain::DomainError::ItemAbsent)),
            "{firmware:?}: {before:?}"
        );
        assert!(
            matches!(again, Err(kcc_domain::DomainError::ItemExists)),
            "{firmware:?}: {again:?}"
        );
        assert_eq!(
            sent(&fixture),
            ["nvox sip line-1 disable", "no nvox sip line-1 disable"],
            "{firmware:?}"
        );
        assert_eq!(
            held(&fixture, "nvox sip line-1 disable")?,
            Vec::<String>::new()
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An option of the DECT base is a router-only command: kcc offers it where the catalog has it,
/// and the PIN keeps the catalog's management class.
#[tokio::test]
async fn a_router_only_option_is_set_where_the_catalog_has_it() -> TestResult {
    let fixture = seeded(PROFILES[1], FaultInjection::default()).await?;
    let router = fixture.context();
    let interval = nvox::plan_option(
        router,
        "dect-base.handset-poll-interval",
        None,
        &Change::Set(vec!["30".to_owned()]),
    )
    .await?;
    let name = nvox::plan_option(
        router,
        "dect-handset.name",
        Some("0000000001"),
        &Change::Set(vec!["name-2".to_owned()]),
    )
    .await?;
    let mut changes = fixture.changes().await?;
    run(&mut changes, &interval).await?;
    run(&mut changes, &name).await?;

    assert_eq!(
        sent(&fixture),
        [
            "nvox dect base handset-poll-interval 30",
            "nvox dect handset 0000000001 name \"name-2\""
        ]
    );
    assert_eq!(
        held(&fixture, "nvox dect handset")?,
        ["nvox dect handset 0000000001 name name-2"]
    );
    drop(changes);
    fixture.shutdown().await?;

    let old = seeded(PROFILES[0], FaultInjection::default()).await?;
    let refused = nvox::plan_option(
        old.context(),
        "dect-base.handset-poll-interval",
        None,
        &Change::Set(vec!["30".to_owned()]),
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(kcc_domain::DomainError::Validation { issues: _ })
        ),
        "{refused:?}"
    );
    assert_eq!(sent(&old), Vec::<String>::new());
    old.shutdown().await?;
    Ok(())
}
