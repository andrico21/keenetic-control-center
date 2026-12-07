//! Removing a DNS server.
//!
//! One `no` line keyed by the server, verified by the server's key in the running
//! configuration.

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
    dns::{self, DnsChange},
};
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// A DNS-over-HTTPS resolver of the tests.
const URL: &str = "https://doh-1.example.invalid/dns-query";

/// The removals of the tests (each protocol, and a plain server with and without its
/// domain and interface), each with the line that configures its server and the line kcc
/// must send.
fn removals() -> [(DnsChange, &'static str, &'static str); 4] {
    [
        (
            DnsChange::RemoveHttpsUpstream {
                url: URL.to_owned(),
            },
            "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm on ISP",
            "no dns-proxy https upstream https://doh-1.example.invalid/dns-query",
        ),
        (
            DnsChange::RemoveTlsUpstream {
                address: "192.0.2.67".to_owned(),
                port: Some(853),
            },
            "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid",
            "no dns-proxy tls upstream 192.0.2.67 853",
        ),
        (
            DnsChange::RemoveNameServer {
                address: "198.51.100.54".to_owned(),
                domain: Some(String::new()),
                interface: Some("ISP".to_owned()),
            },
            "ip name-server 198.51.100.54 \"\" on ISP",
            "no ip name-server 198.51.100.54 \"\" on ISP",
        ),
        (
            DnsChange::RemoveNameServer {
                address: "192.0.2.53".to_owned(),
                domain: None,
                interface: None,
            },
            "ip name-server 192.0.2.53",
            "no ip name-server 192.0.2.53",
        ),
    ]
}

/// Whether the running configuration `running` has the line `held`.
fn listed(running: &str, held: &str) -> bool {
    running.lines().any(|line| line.trim() == held)
}

/// Todo 25: each server is removed by one `no` line naming only its key, and verified.
///
/// A row of the same address on another interface stays.
#[tokio::test]
async fn a_removed_server_is_gone_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let kept = "ip name-server 198.51.100.54 \"\" on Bridge0";
        assert!(fixture.handle().configure(kept));
        for (_change, held, _sent) in removals() {
            assert!(fixture.handle().configure(held), "{held}");
        }
        let mut changes = fixture.changes().await?;
        for (change, held, sent) in removals() {
            let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
            let [command] = request.commands.as_slice() else {
                return Err("one command".into());
            };
            assert_eq!(command.expose_for_send()?.as_str(), sent, "{firmware:?}");

            let outcome = changes.apply_cli(request).await;

            assert!(outcome.is_ok(), "{firmware:?} {sent}: {outcome:?}");
            let running = fixture.handle().running_config_text();
            assert!(!listed(&running, held), "{firmware:?} {held}: {running}");
        }
        let running = fixture.handle().running_config_text();
        assert!(listed(&running, kept), "{firmware:?}: {running}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a removal the router acknowledges but does not apply fails on its command.
///
/// A server held with other options (here the HTTPS one with `json`) still counts as the
/// server. A plain server is checked on its `show rc ip name-server` row.
#[tokio::test]
async fn a_server_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        for (_change, held, _sent) in removals() {
            let other = held.replace(" dnsm on ISP", " json");
            assert!(fixture.handle().configure(&other), "{other}");
        }
        let mut changes = fixture.changes().await?;
        for (change, held, _sent) in removals() {
            let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
            let path =
                request
                    .commands
                    .first()
                    .map(|command| match command.validated().path.as_str() {
                        "ip name-server" => "show/rc/ip/name-server".to_owned(),
                        other => other.to_owned(),
                    });

            let outcome = changes.apply_cli(request).await;

            match outcome {
                Err(WorkflowError::VerificationFailed { field }) => {
                    assert_eq!(Some(field), path, "{firmware:?} {held}");
                }
                other => {
                    return Err(
                        format!("{firmware:?} {held}: expected a failure, got {other:?}").into(),
                    );
                }
            }
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a plain server is removed by its exact row.
///
/// The same address on an interface stays, and the removal is verified while that row is
/// still there.
#[tokio::test]
async fn a_plain_server_is_removed_beside_its_address_on_an_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let bound = "ip name-server 198.51.100.54 \"\" on ISP";
        let plain = "ip name-server 198.51.100.54";
        for line in [bound, plain] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let change = DnsChange::RemoveNameServer {
            address: "198.51.100.54".to_owned(),
            domain: None,
            interface: None,
        };
        let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(request).await;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let running = fixture.handle().running_config_text();
        assert!(!listed(&running, plain), "{firmware:?}: {running}");
        assert!(listed(&running, bound), "{firmware:?}: {running}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a removal whose exact row the router does not list is refused unsent.
///
/// The cases are an unknown address, a plain server whose address the router lists only on
/// an interface, a TLS server on another port, and an HTTPS server not configured.
#[tokio::test]
async fn a_server_the_router_does_not_list_is_refused_before_anything_is_sent() -> TestResult {
    let plain = |address: &str, domain: Option<&str>, interface: Option<&str>| {
        DnsChange::RemoveNameServer {
            address: address.to_owned(),
            domain: domain.map(str::to_owned),
            interface: interface.map(str::to_owned),
        }
    };
    let tls = |port| DnsChange::RemoveTlsUpstream {
        address: "192.0.2.67".to_owned(),
        port,
    };
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "ip name-server 198.51.100.54 \"\" on ISP",
            "dns-proxy tls upstream 192.0.2.67 853",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        for (change, listed) in [
            (plain("192.0.2.99", None, None), false),
            (plain("198.51.100.54", None, None), false),
            (plain("198.51.100.54", Some(""), Some("ISP")), true),
            (tls(Some(1853)), false),
            (tls(Some(853)), true),
            (tls(None), true),
            (
                DnsChange::RemoveHttpsUpstream {
                    url: URL.to_owned(),
                },
                false,
            ),
        ] {
            let checked = dns::require_listed(fixture.context(), &change).await;
            if listed {
                assert!(checked.is_ok(), "{firmware:?} {change:?}: {checked:?}");
            } else {
                assert!(
                    matches!(checked, Err(DomainError::DnsServerAbsent)),
                    "{firmware:?} {change:?}: {checked:?}"
                );
            }
        }
        let added = DnsChange::NameServer {
            address: "192.0.2.99".to_owned(),
        };
        drop(dns::require_listed(fixture.context(), &added).await?);
        let sent = fixture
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
            .filter(|line| !line.starts_with("show "))
            .count();
        assert_eq!(sent, 0, "{firmware:?}: nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a removal naming a server that is not one CLI word is refused by the planner.
#[tokio::test]
async fn a_removal_with_an_unsafe_word_is_refused_by_the_planner() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let change = DnsChange::RemoveHttpsUpstream {
            url: "https://doh.example.invalid/q; reboot".to_owned(),
        };

        let planned = dns::plan_change(fixture.context(), &change);

        assert!(planned.is_err(), "{firmware:?}: {planned:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}
