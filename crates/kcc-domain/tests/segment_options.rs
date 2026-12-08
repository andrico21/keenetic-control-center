//! The options of a segment and of the router's multicast and IPv6 services.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "segment_options/foreign.rs"]
mod foreign;
#[path = "segment_options/guards.rs"]
mod guards;
#[path = "segment_options/neighbours.rs"]
mod neighbours;
#[path = "segment_options/single_lines.rs"]
mod single_lines;
#[path = "segment_options/subnet_add.rs"]
mod subnet_add;
#[path = "segment_options/subnet_compensation.rs"]
mod subnet_compensation;
#[path = "segment_options/subnet_foreign.rs"]
mod subnet_foreign;
#[path = "segment_options/subnet_sweep.rs"]
mod subnet_sweep;
#[path = "segment_options/subnets.rs"]
mod subnets;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    segments::options::{
        self,
        error::OptionError,
        model::{IgmpRole, IgmpVersion, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// `name` as an object name.
fn name(text: &str) -> TestResult<ObjectName> {
    Ok(text.parse()?)
}

/// The lines of the running configuration whose first word is one of `words`, trimmed and
/// with the lines of their contexts after them.
fn lines_of(running: &str, words: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let mut inside = false;
    for line in running.lines() {
        let trimmed = line.trim();
        if !line.starts_with(' ') && !line.starts_with('!') {
            inside = words
                .iter()
                .any(|word| trimmed.split(' ').next() == Some(word));
        }
        if inside && !trimmed.is_empty() && !trimmed.starts_with('!') {
            found.push(trimmed.to_owned());
        }
    }
    found
}

/// The `no` lines the router was sent, in order.
fn removals(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no "))
        .collect()
}

/// A subnet `Home` on `Bridge0` handing out addresses by `mode`.
fn subnet(mode: Ipv6Mode) -> TestResult<Ipv6Subnet> {
    let mut subnet = Ipv6Subnet::new(name("Home")?, name("Bridge0")?);
    subnet.mode = Some(mode);
    subnet.prefix_length = Some(64);
    Ok(subnet)
}

/// Todo 44 (B3): the multicast DNS relay and its enforcement are one line each way, the line
/// verified in the running configuration and the state read back from `show rc mdns`.
#[tokio::test]
async fn the_mdns_relay_is_switched_off_and_on_and_enforced() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let off = SegmentOption::MdnsRelay { enabled: false };
        drop(options::apply(&mut changes, router, &off).await?);
        let enforce = SegmentOption::MdnsEnforce { enabled: true };
        drop(options::apply(&mut changes, router, &enforce).await?);

        let state = options::read_options(router).await?.mdns;
        assert_eq!(
            (state.disabled, state.enforced),
            (true, true),
            "{firmware:?}"
        );
        assert_eq!(
            lines_of(&fixture.handle().running_config_text(), &["mdns"]),
            ["mdns", "reflector disable", "reflector enforce"]
        );

        let on = SegmentOption::MdnsRelay { enabled: true };
        drop(options::apply(&mut changes, router, &on).await?);

        assert_eq!(removals(&fixture), ["no mdns reflector disable"]);
        assert!(!options::read_options(router).await?.mdns.disabled);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): fast leave and the forced IGMP version are settings of the proxy, each cleared
/// by its own `no` line.
#[tokio::test]
async fn the_igmp_proxy_fast_leave_and_forced_version_are_set_and_cleared() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        for option in [
            SegmentOption::IgmpFastLeave { enabled: true },
            SegmentOption::IgmpForce(Some(IgmpVersion::V2)),
        ] {
            drop(options::apply(&mut changes, router, &option).await?);
        }

        let pinned = options::read_options(router).await?.igmp;
        assert_eq!(
            (pinned.fast_leave, pinned.force.as_deref()),
            (true, Some("igmp-v2")),
            "{firmware:?}"
        );

        for option in [
            SegmentOption::IgmpFastLeave { enabled: false },
            SegmentOption::IgmpForce(None),
        ] {
            drop(options::apply(&mut changes, router, &option).await?);
        }

        assert_eq!(
            removals(&fixture),
            ["no igmp-proxy fast-leave", "no igmp-proxy force"]
        );
        let state = options::read_options(router).await?.igmp;
        assert_eq!((state.fast_leave, state.force), (false, None));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): an IGMP role belongs to its own interface: it is written on the interface named
/// and read back from that interface's row, never from a neighbour's.
#[tokio::test]
async fn an_igmp_role_is_written_on_its_own_interface_and_read_back_from_its_row() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("interface Bridge1 igmp downstream")
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        let downstream = SegmentOption::IgmpRole {
            interface: name("Bridge0")?,
            role: IgmpRole::Downstream,
            enabled: true,
        };

        drop(options::apply(&mut changes, router, &downstream).await?);

        let roles = options::read_options(router).await?.igmp_roles;
        let listed: Vec<_> = roles
            .iter()
            .map(|row| (row.interface.as_str(), row.downstream))
            .collect();
        assert_eq!(
            listed,
            [("Bridge0", true), ("Bridge1", true)],
            "{firmware:?}"
        );

        let off = SegmentOption::IgmpRole {
            interface: name("Bridge0")?,
            role: IgmpRole::Downstream,
            enabled: false,
        };
        drop(options::apply(&mut changes, router, &off).await?);

        assert_eq!(removals(&fixture), ["no interface Bridge0 igmp downstream"]);
        assert_eq!(
            options::read_options(router).await?.igmp_roles.len(),
            1,
            "the neighbour keeps its role"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): a neighbour interface that has the role never stands in for the one that was
/// written: a router that acknowledges the line and keeps nothing fails the read-back.
#[tokio::test]
async fn a_neighbours_igmp_role_never_verifies_the_written_one() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(
            fixture
                .handle()
                .configure("interface Bridge1 igmp downstream")
        );
        let mut changes = fixture.changes().await?;
        let option = SegmentOption::IgmpRole {
            interface: name("Bridge0")?,
            role: IgmpRole::Downstream,
            enabled: true,
        };

        let outcome = options::apply(&mut changes, fixture.context(), &option).await;

        assert!(
            matches!(
                outcome,
                Err(OptionError::Workflow(WorkflowError::VerificationFailed {
                    field: _
                }))
            ),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): the PPPoE pass-through is set as one pair, read back, and removed; removing
/// what is not set is a typed refusal that sends nothing.
#[tokio::test]
async fn the_pppoe_pass_through_is_set_read_and_removed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let absent = options::plan_option(router, &SegmentOption::RemovePppoePass).await;
        assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");

        let set = SegmentOption::PppoePass {
            wan: name("GigabitEthernet0/1")?,
            lan: name("Bridge0")?,
        };
        drop(options::apply(&mut changes, router, &set).await?);

        let pass = options::read_options(router).await?.pppoe_pass;
        assert_eq!(
            pass.map(|pair| (pair.wan, pair.lan)),
            Some((
                Some("GigabitEthernet0/1".to_owned()),
                Some("Bridge0".to_owned())
            )),
            "{firmware:?}"
        );
        assert_eq!(
            lines_of(&fixture.handle().running_config_text(), &["pppoe"]),
            ["pppoe pass through GigabitEthernet0/1 Bridge0"]
        );

        drop(options::apply(&mut changes, router, &SegmentOption::RemovePppoePass).await?);

        assert_eq!(removals(&fixture), ["no pppoe pass through"]);
        assert_eq!(options::read_options(router).await?.pppoe_pass, None);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
