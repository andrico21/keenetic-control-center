//! The switches of the SMB server, `WebDAV` and the printers: a line that is on while it is
//! configured, read back with the lines beside it, and a printer named as the router lists it.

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
    applications::{self, switch::Switch},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::json;

use crate::{
    expected::expected,
    ntce_support::{held, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// The two printers the router lists: the first with both switches on in its configuration.
fn printers() -> [(&'static str, serde_json::Value); 1] {
    [(
        "printers",
        json!({"printer-1": {"id": "printer-1"}, "Printer-2": {"id": "Printer-2"}}),
    )]
}

/// A router that lists two printers and has `printer-1` configured with `lines`.
async fn with_printers(firmware: Firmware, lines: &[&str]) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_show(firmware, printers()).await?;
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// Each switch of the SMB server and `WebDAV` is one line while it is on and its `no` form while it
/// is off.
///
/// The other lines of the family stay, and switching on a line that opens files to more of the
/// network is a management change, in both directions for `WebDAV` (the catalog classes the whole
/// `ip http` tree so) and in one for the SMB server.
#[tokio::test]
async fn a_switch_is_one_line_and_what_opens_files_is_a_management_change() -> TestResult {
    let cases: [(Switch, &str, Risk, Risk); 5] = [
        (
            Switch::CifsAutomount,
            "cifs automount",
            Risk::Management,
            Risk::Write,
        ),
        (
            Switch::CifsMapHidden,
            "cifs map-hidden",
            Risk::Write,
            Risk::Write,
        ),
        (
            Switch::CifsPermissive,
            "cifs permissive",
            Risk::Management,
            Risk::Write,
        ),
        (
            Switch::WebdavEnable,
            "ip http webdav enable",
            Risk::Management,
            Risk::Management,
        ),
        (
            Switch::WebdavPermissive,
            "ip http webdav permissive",
            Risk::Management,
            Risk::Management,
        ),
    ];
    for firmware in PROFILES {
        for (switch, line, on_risk, off_risk) in cases {
            let fixture = Fixture::spawn(firmware).await?;
            let mut changes = fixture.changes().await?;

            let on = applications::plan_switch(fixture.context(), switch, None, true).await?;
            drop(applications::apply(&mut changes, &on).await?);
            let shown = applications::read(fixture.context()).await?;
            let off = applications::plan_switch(fixture.context(), switch, None, false).await?;
            drop(applications::apply(&mut changes, &off).await?);
            let gone = applications::read(fixture.context()).await?;

            assert_eq!(on.risk, on_risk, "{firmware:?}: {switch:?} on");
            assert_eq!(off.risk, off_risk, "{firmware:?}: {switch:?} off");
            assert!(shown.is_on(switch, None), "{switch:?} reads back as on");
            assert!(!gone.is_on(switch, None), "{switch:?} reads back as off");
            assert_eq!(sent(&fixture), [line.to_owned(), format!("no {line}")]);
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A switch keeps the other lines of its family: switching one flag off leaves the other flags
/// and the shares, and the plan reads each of them back as still configured.
#[tokio::test]
async fn a_switch_leaves_the_lines_beside_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "cifs automount",
            "cifs permissive",
            "cifs share docs volume-1:/docs",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        let off = applications::plan_switch(fixture.context(), Switch::CifsPermissive, None, false)
            .await?;
        let request = applications::change_request(&off)?;
        drop(applications::apply(&mut changes, &off).await?);

        assert_eq!(
            expected(&request.verify, true),
            ["cifs automount", "cifs share docs volume-1:/docs"],
            "{firmware:?}"
        );
        assert_eq!(expected(&request.verify, false), ["cifs permissive"]);
        assert_eq!(
            held(&fixture, "cifs")?,
            ["cifs automount", "cifs share docs volume-1:/docs"]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 6: a router that acknowledges a switch line and keeps the old state fails the
/// read-back, on and off.
#[tokio::test]
async fn a_switch_the_router_acknowledges_and_does_not_keep_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(fixture.handle().configure("cifs automount"));
        let mut changes = fixture.changes().await?;
        let plans = [
            applications::plan_switch(fixture.context(), Switch::CifsMapHidden, None, true).await?,
            applications::plan_switch(fixture.context(), Switch::CifsAutomount, None, false)
                .await?,
        ];
        for plan in &plans {
            let outcome = applications::apply(&mut changes, plan).await;
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {outcome:?}"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A printer is named as the router lists it, in `show printers` or in its configuration.
///
/// Another letter case and an unlisted id are refused as absent with nothing sent; a printer named
/// for a switch that is not a printer's, and none for one that is, are refused too.
#[tokio::test]
async fn a_printer_is_named_exactly_as_the_router_lists_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_printers(firmware, &["printer printer-3 bidirectional"]).await?;
        let mut changes = fixture.changes().await?;

        let case = applications::plan_switch(
            fixture.context(),
            Switch::PrinterBidirectional,
            Some("PRINTER-1"),
            true,
        )
        .await;
        let unlisted = applications::plan_switch(
            fixture.context(),
            Switch::PrinterBidirectional,
            Some("printer-9"),
            true,
        )
        .await;
        let surplus = applications::plan_switch(
            fixture.context(),
            Switch::CifsAutomount,
            Some("printer-1"),
            true,
        )
        .await;
        let missing =
            applications::plan_switch(fixture.context(), Switch::PrinterStatusPolling, None, true)
                .await;
        for id in ["printer-1", "Printer-2", "printer-3"] {
            let plan = applications::plan_switch(
                fixture.context(),
                Switch::PrinterStatusPolling,
                Some(id),
                true,
            )
            .await?;
            assert_eq!(plan.risk, Risk::Write, "{firmware:?}: {id}");
            drop(applications::apply(&mut changes, &plan).await?);
        }

        assert!(matches!(case, Err(DomainError::ItemAbsent)), "{firmware:?}");
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        assert!(matches!(
            surplus,
            Err(DomainError::Validation { issues: _ })
        ));
        assert!(matches!(
            missing,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(
            sent(&fixture),
            [
                "printer printer-1 status-polling",
                "printer Printer-2 status-polling",
                "printer printer-3 status-polling"
            ]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A printer's switch is read back as the printer's own line with the printer's other lines
/// beside it, and the page lists a printer the router merely lists and one it has configured.
#[tokio::test]
async fn a_printer_switch_is_read_back_beside_the_printers_other_line() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_printers(firmware, &["printer printer-1 bidirectional"]).await?;
        let mut changes = fixture.changes().await?;

        let plan = applications::plan_switch(
            fixture.context(),
            Switch::PrinterStatusPolling,
            Some("printer-1"),
            true,
        )
        .await?;
        let request = applications::change_request(&plan)?;
        drop(applications::apply(&mut changes, &plan).await?);
        let state = applications::read(fixture.context()).await?;

        assert_eq!(
            expected(&request.verify, true),
            [
                "printer printer-1 status-polling",
                "printer printer-1 bidirectional"
            ],
            "{firmware:?}"
        );
        let ids: Vec<&str> = state
            .printers
            .iter()
            .map(|found| found.id.as_str())
            .collect();
        assert_eq!(ids, ["printer-1", "Printer-2"], "{firmware:?}");
        assert!(state.is_on(Switch::PrinterBidirectional, Some("printer-1")));
        assert!(state.is_on(Switch::PrinterStatusPolling, Some("printer-1")));
        assert!(!state.is_on(Switch::PrinterStatusPolling, Some("Printer-2")));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
