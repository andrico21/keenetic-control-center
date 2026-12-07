//! What a DNS server change checks and sends besides its read-back.
//!
//! A removal is refused unsent unless the router lists exactly the row it names, and a
//! read that fails is reported as such. An add without the optional arguments the
//! router defaults names the default in the line it sends.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    dns::{self, DnsChange, TlsUpstream},
};
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// The only line `change` sends, planned on `fixture`'s router.
fn sent_line(fixture: &Fixture, change: &DnsChange) -> TestResult<String> {
    let request = dns::change_request(&dns::plan_change(fixture.context(), change)?)?;
    let [command] = request.commands.as_slice() else {
        return Err("one command".into());
    };
    Ok(command.expose_for_send()?.as_str().to_owned())
}

/// Plans `change` on `fixture`'s router and applies it.
async fn applied(fixture: &Fixture, change: &DnsChange) -> TestResult<Result<(), WorkflowError>> {
    let request = dns::change_request(&dns::plan_change(fixture.context(), change)?)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await.map(drop);
    drop(changes);
    Ok(outcome)
}

/// Todo 25: removing one DNS-over-HTTPS server while the router lists only another is
/// refused as not listed.
#[tokio::test]
async fn removing_a_doh_server_beside_another_one_is_refused_as_not_listed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let held = "dns-proxy https upstream https://doh-2.example.invalid/dns-query dnsm";
        assert!(fixture.handle().configure(held));
        let change = DnsChange::RemoveHttpsUpstream {
            url: "https://doh-1.example.invalid/dns-query".to_owned(),
        };

        let checked = dns::require_listed(fixture.context(), &change).await;

        assert!(
            matches!(checked, Err(DomainError::DnsServerAbsent)),
            "{firmware:?}: {checked:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a removal whose check cannot read the router reports the read's error, never
/// that the server is not listed.
#[tokio::test]
async fn a_removal_check_that_cannot_read_reports_the_read_error() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().fail_read_matching("name-server", 1);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(fixture.handle().configure("ip name-server 192.0.2.53"));
        let change = DnsChange::RemoveNameServer {
            address: "192.0.2.53".to_owned(),
            domain: None,
            interface: None,
        };

        let checked = dns::require_listed(fixture.context(), &change).await;

        assert!(
            matches!(checked, Err(DomainError::Workflow(WorkflowError::Rci(_)))),
            "{firmware:?}: {checked:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a DNS-over-TLS server added without a port sends the default port, 853, and
/// a router that applies it verifies it.
#[tokio::test]
async fn a_dot_server_without_a_port_is_sent_on_853_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let change = DnsChange::TlsUpstream(TlsUpstream::new("192.0.2.67"));
        assert_eq!(
            sent_line(&fixture, &change)?,
            "dns-proxy tls upstream 192.0.2.67 853",
            "{firmware:?}"
        );

        let outcome = applied(&fixture, &change).await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a plain server removed by its interface alone names the router's empty
/// domain, `""`, and the row on that interface is removed and verified.
#[tokio::test]
async fn a_plain_server_removed_by_its_interface_names_the_empty_domain() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let held = "ip name-server 198.51.100.54 \"\" on ISP";
        assert!(fixture.handle().configure(held));
        let change = DnsChange::RemoveNameServer {
            address: "198.51.100.54".to_owned(),
            domain: None,
            interface: Some("ISP".to_owned()),
        };
        drop(dns::require_listed(fixture.context(), &change).await?);
        assert_eq!(
            sent_line(&fixture, &change)?,
            "no ip name-server 198.51.100.54 \"\" on ISP",
            "{firmware:?}"
        );

        let outcome = applied(&fixture, &change).await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let running = fixture.handle().running_config_text();
        assert!(
            !running.lines().any(|line| line.trim() == held),
            "{firmware:?}: {running}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
