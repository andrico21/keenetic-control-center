//! The content filter assigned to an interface: read, set and removed by the interface.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "dns_filter_assign/guards.rs"]
mod guards;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    dns::{self, DnsChange, configured::FilterKind},
    segments::options,
};
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// Todo 44 (B3): a profile assigned to an interface is listed with the interface and the
/// profile, a preset as a preset.
#[tokio::test]
async fn the_filters_assigned_to_interfaces_are_listed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dns-proxy filter assign interface profile Bridge0 profile-1",
            "dns-proxy filter assign interface preset Bridge1 preset-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }

        let filters = options::read_options(fixture.context()).await?.filters;

        let listed: Vec<_> = filters
            .iter()
            .map(|row| (row.interface.as_str(), row.kind, row.name.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("Bridge0", FilterKind::Profile, "profile-1"),
                ("Bridge1", FilterKind::Preset, "preset-1")
            ],
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): removing an assignment sends one `no` line naming the interface, and the
/// assignment of another interface stays.
#[tokio::test]
async fn an_assignment_is_removed_by_its_interface_and_a_neighbour_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dns-proxy filter assign interface profile Bridge0 profile-1",
            "dns-proxy filter assign interface profile Bridge1 profile-2",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();
        let change = DnsChange::RemoveAssignInterfaceProfile {
            interface: "Bridge0".to_owned(),
            profile: None,
        };
        let mut changes = fixture.changes().await?;

        drop(dns::require_listed(router, &change).await?);
        let request = dns::change_request(&dns::plan_change(router, &change)?)?;
        let [command] = request.commands.as_slice() else {
            return Err("one command".into());
        };
        assert_eq!(
            command.expose_for_send()?.as_str(),
            "no dns-proxy filter assign interface profile Bridge0"
        );
        drop(changes.apply_cli(request).await?);

        let filters = options::read_options(router).await?.filters;
        let listed: Vec<_> = filters.iter().map(|row| row.interface.as_str()).collect();
        assert_eq!(listed, ["Bridge1"], "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): removing an assignment the router does not list, or one of the other kind,
/// is a typed refusal before anything is sent.
#[tokio::test]
async fn removing_an_assignment_that_is_not_there_is_refused_before_anything_is_sent() -> TestResult
{
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("dns-proxy filter assign interface preset Bridge0 preset-1")
        );
        let before = fixture.handle().request_log().len();

        for change in [
            DnsChange::RemoveAssignInterfaceProfile {
                interface: "Bridge0".to_owned(),
                profile: None,
            },
            DnsChange::RemoveAssignInterfacePreset {
                interface: "Bridge1".to_owned(),
                preset: None,
            },
        ] {
            let refused = dns::require_listed(fixture.context(), &change).await;
            assert!(
                matches!(refused, Err(DomainError::DnsEntryAbsent)),
                "{firmware:?}: {refused:?}"
            );
        }

        let commands: usize = fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .map(|record| record.commands().flatten().count())
            .sum();
        assert_eq!(commands, 0, "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): a removal the router acknowledges but does not apply is reported as not
/// applied.
#[tokio::test]
async fn an_assignment_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(
            fixture
                .handle()
                .configure("dns-proxy filter assign interface profile Bridge0 profile-1")
        );
        let change = DnsChange::RemoveAssignInterfaceProfile {
            interface: "Bridge0".to_owned(),
            profile: None,
        };
        let mut changes = fixture.changes().await?;
        let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;

        let outcome = changes.apply_cli(request).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
