//! DNS server writes over the `show rc` shapes a 5.1.10 router gives.
//!
//! An encrypted upstream is an object row named by the catalog's arguments, a plain server a
//! row keyed by its address, domain and interface.
//!
//! Each probe keeps a router that acknowledges every write without applying it (the
//! `silent_noop_path("parse")` fault) beside a row of the same server with other
//! arguments, so a read-back that matches by prefix or by a subset reports a success the
//! router did not make.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::dns::{self, DnsChange, HttpsUpstream, TlsUpstream};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// A DNS-over-HTTPS resolver of the probes.
const URL: &str = "https://doh-1.example.invalid/dns-query";

/// Applies `change` on a router that ignores every write and already holds `lines`;
/// returns the workflow's outcome.
async fn ignored(
    firmware: Firmware,
    lines: &[&str],
    change: &DnsChange,
) -> TestResult<Result<(), WorkflowError>> {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let request = dns::change_request(&dns::plan_change(fixture.context(), change)?)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await.map(drop);
    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome)
}

/// The field a failed verification named, or why the outcome is not one.
fn failed_field(outcome: Result<(), WorkflowError>) -> TestResult<String> {
    match outcome {
        Err(WorkflowError::VerificationFailed { field }) => Ok(field),
        other => Err(format!("expected VerificationFailed, got {other:?}").into()),
    }
}

/// The `show rc` rows at `pointer` below the requested `tree`.
async fn rows(fixture: &Fixture, tree: Value, pointer: &str) -> TestResult<Value> {
    let answer = fixture.context().client.show_rc(tree).await?;
    Ok(answer
        .configuration_tree()
        .pointer(pointer)
        .cloned()
        .unwrap_or(Value::Null))
}

/// Todo 25: a DNS-over-HTTPS server the router stores as a `{url, format}` row is applied.
///
/// That is the shape a real 5.1.10 router showed after such a write.
#[tokio::test]
async fn a_doh_server_the_router_stores_as_a_row_is_applied() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let change = DnsChange::HttpsUpstream(HttpsUpstream::new(URL).with_format("dnsm"));
        let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(request).await;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        assert_eq!(
            rows(
                &fixture,
                json!({"dns-proxy": {}}),
                "/dns-proxy/https/upstream"
            )
            .await?,
            json!([{"url": URL, "format": "dnsm"}]),
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: a DNS-over-HTTPS server the router does not hold as asked is not applied.
///
/// The router holds another server, the same one with another format, or the same one
/// bound to an interface the request does not name.
#[tokio::test]
async fn a_doh_server_the_router_does_not_hold_as_asked_fails() -> TestResult {
    for firmware in PROFILES {
        let change = DnsChange::HttpsUpstream(HttpsUpstream::new(URL).with_format("dnsm"));
        for held in [
            "dns-proxy https upstream https://doh-2.example.invalid/dns-query dnsm",
            "dns-proxy https upstream https://doh-1.example.invalid/dns-query json",
            "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm on ISP",
        ] {
            let field = failed_field(ignored(firmware, &[held], &change).await?)?;
            assert_eq!(field, "/https/upstream", "{firmware:?} {held}");
        }
    }
    Ok(())
}

/// Todo 25: a DNS-over-TLS server beside the same address with other arguments fails.
///
/// The router holds the address with a server name and an interface the request does not
/// name.
#[tokio::test]
async fn a_dot_server_beside_the_same_address_with_other_arguments_fails() -> TestResult {
    for firmware in PROFILES {
        let held = "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid on ISP";
        let change = DnsChange::TlsUpstream(TlsUpstream::new("192.0.2.67"));
        let field = failed_field(ignored(firmware, &[held], &change).await?)?;
        assert_eq!(field, "/tls/upstream", "{firmware:?}");
    }
    Ok(())
}

/// Todo 25: a plain server beside the same address on an interface is not applied.
///
/// The router holds the address only with an empty domain on an interface (a real
/// 5.1.10 router keeps such rows).
#[tokio::test]
async fn a_plain_server_beside_the_same_address_on_an_interface_fails() -> TestResult {
    for firmware in PROFILES {
        let held = "ip name-server 198.51.100.54 \"\" on ISP";
        let change = DnsChange::NameServer {
            address: "198.51.100.54".to_owned(),
        };
        let field = failed_field(ignored(firmware, &[held], &change).await?)?;
        assert_eq!(field, "show/rc/ip/name-server", "{firmware:?}");
    }
    Ok(())
}

/// Checks that `change` fails, naming `field`, on a router that ignores writes and holds
/// only `held`.
async fn fails_beside(held: &str, change: &DnsChange, field: &str) -> TestResult {
    for firmware in PROFILES {
        let failed = failed_field(ignored(firmware, &[held], change).await?)?;
        assert_eq!(failed, field, "{firmware:?} {held}");
    }
    Ok(())
}

/// A DNS-over-TLS server at `192.0.2.67` with the port 853 named.
fn dot_853() -> DnsChange {
    let mut upstream = TlsUpstream::new("192.0.2.67");
    upstream.port = Some(853);
    DnsChange::TlsUpstream(upstream)
}

/// Todo 25: a DNS-over-TLS server added without a port gets the default port, 853.
///
/// The same address held on port 1853 therefore does not verify it.
#[tokio::test]
async fn a_dot_server_without_a_port_beside_another_port_fails() -> TestResult {
    let change = DnsChange::TlsUpstream(TlsUpstream::new("192.0.2.67"));
    let held = "dns-proxy tls upstream 192.0.2.67 1853";
    fails_beside(held, &change, "/tls/upstream").await
}

/// Todo 25: a DNS-over-HTTPS server added without a format gets the default `dnsm`.
///
/// The same URL held as `json` therefore does not verify it.
#[tokio::test]
async fn a_doh_server_without_a_format_beside_another_format_fails() -> TestResult {
    let change = DnsChange::HttpsUpstream(HttpsUpstream::new(URL));
    let held = format!("dns-proxy https upstream {URL} json");
    fails_beside(&held, &change, "/https/upstream").await
}

/// Todo 25: the same DNS-over-TLS address on an interface is another setting.
#[tokio::test]
async fn a_dot_server_beside_the_same_address_on_an_interface_fails() -> TestResult {
    let held = "dns-proxy tls upstream 192.0.2.67 853 on ISP";
    fails_beside(held, &dot_853(), "/tls/upstream").await
}

/// Todo 25: the same DNS-over-TLS address with a server name is another setting.
#[tokio::test]
async fn a_dot_server_beside_the_same_address_with_a_server_name_fails() -> TestResult {
    let held = "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid";
    fails_beside(held, &dot_853(), "/tls/upstream").await
}

/// Todo 25: the same DNS-over-TLS address on another port is another setting.
#[tokio::test]
async fn a_dot_server_beside_the_same_address_on_another_port_fails() -> TestResult {
    let held = "dns-proxy tls upstream 192.0.2.67 1853";
    fails_beside(held, &dot_853(), "/tls/upstream").await
}

/// Todo 25: the same plain address with a domain and no interface is another setting.
///
/// A real 5.1.10 router holds such a row.
#[tokio::test]
async fn a_plain_server_beside_the_same_address_with_a_domain_fails() -> TestResult {
    let change = DnsChange::NameServer {
        address: "198.51.100.54".to_owned(),
    };
    let held = "ip name-server 198.51.100.54 example.org";
    fails_beside(held, &change, "show/rc/ip/name-server").await
}

/// Todo 25: a plain server and a DNS-over-TLS server the router applies are verified.
#[tokio::test]
async fn plain_and_dot_servers_the_router_applies_are_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip name-server 198.51.100.54 \"\" on ISP")
        );
        let mut upstream = TlsUpstream::new("192.0.2.67");
        upstream.port = Some(853);
        upstream.server_name = Some("dot-1.example.invalid".to_owned());
        let mut changes = fixture.changes().await?;
        for change in [
            DnsChange::NameServer {
                address: "198.51.100.54".to_owned(),
            },
            DnsChange::TlsUpstream(upstream.clone()),
        ] {
            let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
            let outcome = changes.apply_cli(request).await;
            assert!(outcome.is_ok(), "{firmware:?} {change:?}: {outcome:?}");
        }
        assert_eq!(
            rows(
                &fixture,
                json!({"dns-proxy": {}}),
                "/dns-proxy/tls/upstream"
            )
            .await?,
            json!([{"address": "192.0.2.67", "port": 853_u16, "fqdn": "dot-1.example.invalid"}]),
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 25: over the real-shape `show rc dns-proxy` fixture the read-backs hold for the
/// upstreams it lists exactly, and not for an address it lists with more arguments.
#[tokio::test]
async fn the_captured_rows_hold_exactly_what_they_list() -> TestResult {
    let captured: Value = serde_json::from_str(include_str!(
        "../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-dns-proxy.json"
    ))?;
    let proxy = captured.get("dns-proxy").cloned().ok_or("no dns-proxy")?;
    let mut listed = TlsUpstream::new("192.0.2.67");
    listed.port = Some(853);
    listed.server_name = Some("dot-1.example.invalid".to_owned());
    listed.interface = Some("ISP".to_owned());
    for firmware in PROFILES {
        for (change, applied) in [
            (DnsChange::TlsUpstream(listed.clone()), true),
            (
                DnsChange::HttpsUpstream(HttpsUpstream::new(URL).with_format("dnsm")),
                true,
            ),
            (
                DnsChange::TlsUpstream(TlsUpstream::new("192.0.2.67")),
                false,
            ),
        ] {
            let faults = FaultInjection::default()
                .silent_noop_path("parse")
                .rc_override("/dns-proxy", proxy.clone());
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            let request = dns::change_request(&dns::plan_change(fixture.context(), &change)?)?;
            let mut changes = fixture.changes().await?;
            let outcome = changes.apply_cli(request).await;
            drop(changes);
            fixture.shutdown().await?;
            assert_eq!(
                outcome.is_ok(),
                applied,
                "{firmware:?} {change:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}
