//! Importing an OpenVPN or WireGuard connection from a profile the router fetches, on a router
//! that reports KeeneticOS 5.2.
//!
//! The URL is a secret and untrusted: it is checked before anything is sent, and it is in no
//! plan, answer, error, audit entry or trace.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

#[cfg(unix)]
use core::net::Ipv4Addr;
use std::{fs, process};

use kcc_app::{audit::AUDIT_FILE_NAME, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_clients::{
        self,
        tunnel::{
            self, TunnelKind,
            add::TunnelAddError,
            spec::{TunnelField, TunnelSpec},
        },
    },
};
use kcc_testkit::{
    FakeRouter, FakeRouterBuilder, FaultInjection,
    leak::contains_secret,
    model::{Model, Profile},
};
use secrecy::SecretString;

use crate::{
    support::{Fixture, TestResult, TraceCapture},
    tunnel_support::{add, lines_received, requests},
};

/// The fake as a router that reports 5.2.2, with `faults`.
fn router(faults: FaultInjection) -> FakeRouterBuilder {
    FakeRouter::builder(Profile::latest(Model::Kn1811))
        .firmware("5.2.2", "5.02.C.2.0-1")
        .faults(faults)
}

/// A 5.2.2 router with `faults`.
async fn spawn(faults: FaultInjection) -> TestResult<Fixture> {
    Fixture::spawn_builder(router(faults), None).await
}

/// The planted profile address: a path and a query that carry what an access token would.
fn url() -> String {
    format!(
        "https://profiles.example.test/p/planted-path-{pid}?token=planted-token-{pid}",
        pid = process::id()
    )
}

/// An import of `kind` as `id` from the planted address.
fn import(kind: TunnelKind, id: &str) -> TunnelSpec {
    TunnelSpec::new(kind, id.to_owned(), SecretString::from(url()))
}

/// A profile is imported down by one change, read back, and brought up by a second one.
#[tokio::test]
async fn an_import_is_made_down_and_verified_before_it_is_brought_up() -> TestResult {
    for (kind, id) in [
        (TunnelKind::OpenVpn, "OpenVPN0"),
        (TunnelKind::WireGuard, "Wireguard1"),
    ] {
        let fixture = spawn(FaultInjection::default()).await?;
        let mut spec = import(kind, id);
        spec.enabled = true;

        let outcome = add(&fixture, &spec).await?;
        let sent = requests(&fixture);
        let tunnels = tunnel::read(fixture.context()).await?;
        let clients = vpn_clients::read_clients(fixture.context()).await?;
        fixture.shutdown().await?;

        assert!(outcome.is_ok(), "{kind:?}: {outcome:?}");
        let [build, enable] = sent.as_slice() else {
            return Err(format!("{kind:?}: two changes, not {sent:?}").into());
        };
        assert_eq!(build.len(), 1, "{kind:?}: {build:?}");
        assert_eq!(enable, &[format!("interface {id} up")]);
        // An OpenVPN connection is a tunnel row; a WireGuard one is listed with the VPN clients.
        if kind == TunnelKind::WireGuard {
            let state = clients
                .iter()
                .find(|client| client.id == id)
                .and_then(|client| client.state.as_deref());
            assert_eq!(state, Some("up"), "{kind:?}: {clients:?}");
            assert!(tunnels.is_empty(), "{kind:?}: {tunnels:?}");
        } else {
            let [row] = tunnels.as_slice() else {
                return Err(format!("{kind:?}: one connection in {tunnels:?}").into());
            };
            assert_eq!((row.id.as_str(), row.kind, row.up), (id, kind, true));
        }
    }
    Ok(())
}

/// An import that is not asked to come up is left down, after one change.
#[tokio::test]
async fn an_import_that_is_not_asked_to_come_up_is_left_down() -> TestResult {
    let fixture = spawn(FaultInjection::default()).await?;

    let outcome = add(&fixture, &import(TunnelKind::OpenVpn, "OpenVPN0")).await?;
    let sent = requests(&fixture);
    let rows = tunnel::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(rows.iter().all(|row| !row.up), "{rows:?}");
    Ok(())
}

/// The URL reaches the router and nothing else: not a plan, an answer, an error, the audit log or
/// a trace, whether the import works or the router answers with an error that names it.
#[tokio::test]
async fn the_url_is_in_no_plan_answer_error_audit_entry_or_trace() -> TestResult {
    let address = url();
    let trace = TraceCapture::install();
    let fixture = spawn(FaultInjection::default()).await?;
    let spec = import(TunnelKind::OpenVpn, "OpenVPN0");

    let operation = tunnel::plan_add(fixture.context(), &spec).await?;
    assert!(!contains_secret(&format!("{operation:?}"), &address));
    assert!(!contains_secret(
        &serde_json::to_string(&operation.requests)?,
        &address
    ));
    assert!(!contains_secret(&format!("{spec:?}"), &address));
    let worked = add(&fixture, &spec).await?;
    let rows = tunnel::read(fixture.context()).await?;
    assert!(worked.is_ok(), "{worked:?}");
    assert!(!contains_secret(&format!("{rows:?}"), &address));
    assert!(!contains_secret(
        &fixture.handle().running_config_text(),
        &address
    ));
    let audit = fs::read(fixture.state_dir().join(AUDIT_FILE_NAME))?;
    assert!(!contains_secret(&String::from_utf8(audit)?, &address));
    fixture.shutdown().await?;

    let echoing = FaultInjection::default()
        .fail_parse_matching("import", 1)
        .parse_failure_message(format!("could not fetch {address}"));
    let refused = spawn(echoing).await?;
    let failed = add(&refused, &import(TunnelKind::WireGuard, "Wireguard0")).await?;
    let error = failed.err().ok_or("the refused import was reported done")?;
    assert!(!contains_secret(&format!("{error:?}"), &address));
    assert!(!contains_secret(&error.to_string(), &address));
    let workflow = WorkflowError::from(error);
    assert!(!contains_secret(&format!("{workflow:?}"), &address));
    assert!(!contains_secret(&workflow.to_string(), &address));
    let refusal_audit = fs::read(refused.state_dir().join(AUDIT_FILE_NAME)).unwrap_or_default();
    assert!(!contains_secret(
        &String::from_utf8(refusal_audit)?,
        &address
    ));
    refused.shutdown().await?;
    assert!(!contains_secret(&trace.text()?, &address));
    Ok(())
}

/// An address the router may not be asked to fetch is refused before anything is sent.
#[tokio::test]
async fn an_address_the_router_may_not_fetch_is_refused_before_anything_is_sent() -> TestResult {
    let long = format!("https://example.test/{}", "a".repeat(240));
    for kind in [TunnelKind::OpenVpn, TunnelKind::WireGuard] {
        for address in [
            "",
            "example.test/profile",
            "ftp://example.test/profile",
            "file:///etc/passwd",
            "https://user:word@example.test/p",
            "https://user@example.test/p",
            "https://localhost/p",
            "https://127.0.0.1/p",
            "https://example.test/p q",
            "https://example.test/p\nno interface Bridge0",
            "https://example.test/p;reboot",
            "https://example.test/p\"x",
            long.as_str(),
        ] {
            let fixture = spawn(FaultInjection::default()).await?;
            let before = lines_received(&fixture);
            let spec = TunnelSpec::new(
                kind,
                "OpenVPN0".replace("OpenVPN", kind.prefix()),
                SecretString::from(address.to_owned()),
            );

            let planned = tunnel::plan_add(fixture.context(), &spec).await;
            let outcome = add(&fixture, &spec).await?;
            let after = lines_received(&fixture);
            fixture.shutdown().await?;

            assert!(
                matches!(&planned, Err(DomainError::Validation { issues: _ })),
                "{kind:?} {address:?}: {planned:?}"
            );
            assert!(
                matches!(
                    &outcome,
                    Err(TunnelAddError::Domain(DomainError::Validation {
                        issues: _
                    }))
                ),
                "{kind:?} {address:?}: {outcome:?}"
            );
            assert_eq!(before, after, "{kind:?} {address:?}");
        }
    }
    Ok(())
}

/// An import takes no login, password, description, near end or address: only a name, the
/// address of the profile and whether to bring it up.
#[test]
fn an_import_takes_nothing_but_a_name_an_address_and_the_switch() {
    let mut login = import(TunnelKind::OpenVpn, "OpenVPN0");
    login.login = Some("user-5".to_owned());
    let mut password = import(TunnelKind::OpenVpn, "OpenVPN0");
    password.password = Some(SecretString::from("planted".to_owned()));
    let mut description = import(TunnelKind::WireGuard, "Wireguard0");
    description.description = Some("host-5".to_owned());
    let mut source = import(TunnelKind::WireGuard, "Wireguard0");
    source.source = Some("192.0.2.5".to_owned());
    let mut address = import(TunnelKind::WireGuard, "Wireguard0");
    address.address = Some(("192.0.2.5".to_owned(), "255.255.255.0".to_owned()));
    let wrong_name = import(TunnelKind::WireGuard, "OpenVPN0");

    assert_eq!(login.invalid_fields(), [TunnelField::Login]);
    assert_eq!(password.invalid_fields(), [TunnelField::Password]);
    assert_eq!(description.invalid_fields(), [TunnelField::Description]);
    assert_eq!(source.invalid_fields(), [TunnelField::Source]);
    assert_eq!(
        address.invalid_fields(),
        [TunnelField::Address, TunnelField::Mask]
    );
    assert_eq!(wrong_name.invalid_fields(), [TunnelField::Id]);
    assert_eq!(
        import(TunnelKind::OpenVpn, "OpenVPN0")
            .invalid_fields()
            .len(),
        0
    );
}

/// A router that reports 5.1 has no import command: the plan is refused before any line.
#[tokio::test]
async fn a_router_without_the_command_refuses_the_import_unsent() -> TestResult {
    let fixture =
        Fixture::spawn_builder(FakeRouter::builder(Profile::latest(Model::Kn1811)), None).await?;
    let before = lines_received(&fixture);

    let planned =
        tunnel::plan_add(fixture.context(), &import(TunnelKind::OpenVpn, "OpenVPN0")).await;
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(
        matches!(planned, Err(DomainError::Validation { issues: _ })),
        "{planned:?}"
    );
    assert_eq!(before, after);
    Ok(())
}

/// An import over a connection that exists is destructive, over a name that only folds to it,
/// refused.
///
/// A new connection is an ordinary write; an import over one that exists replaces its keys and
/// peers, so it is destructive, and a management change where it may carry kcc's own. A name
/// that only folds to the listed one, and an interface of another kind, are never imported over.
#[tokio::test]
async fn an_import_over_an_existing_connection_is_destructive_and_only_over_its_own_name()
-> TestResult {
    let fixture = spawn(FaultInjection::default()).await?;
    assert!(fixture.handle().configure("interface OpenVPN0"));

    let fresh =
        tunnel::plan_add(fixture.context(), &import(TunnelKind::OpenVpn, "OpenVPN1")).await?;
    let over =
        tunnel::plan_add(fixture.context(), &import(TunnelKind::OpenVpn, "OpenVPN0")).await?;
    let before = lines_received(&fixture);
    let mut folded = Vec::new();
    for name in ["OpenVPN00", "OpenVPN000"] {
        folded.push(tunnel::plan_add(fixture.context(), &import(TunnelKind::OpenVpn, name)).await);
    }
    // Another connection that folds to the name, listed beside the exact one, is no overwrite either.
    assert!(fixture.handle().configure("interface OpenVPN00"));
    folded
        .push(tunnel::plan_add(fixture.context(), &import(TunnelKind::OpenVpn, "OpenVPN0")).await);
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    let other_kind = spawn(FaultInjection::default()).await?;
    assert!(
        other_kind
            .handle()
            .configure("interface OpenVPN0 wireguard listen-port 51820")
    );
    let wrong_kind = tunnel::plan_add(
        other_kind.context(),
        &import(TunnelKind::OpenVpn, "OpenVPN0"),
    )
    .await;
    other_kind.shutdown().await?;

    let unreached = Fixture::spawn_unreached_builder(router(FaultInjection::default())).await?;
    assert!(unreached.handle().configure("interface OpenVPN0"));
    let carried = tunnel::plan_add(
        unreached.context(),
        &import(TunnelKind::OpenVpn, "OpenVPN0"),
    )
    .await?;
    unreached.shutdown().await?;

    assert_eq!(fresh.risk, Risk::Write);
    assert_eq!(over.risk, Risk::Destructive);
    assert_eq!(carried.risk, Risk::Management);
    assert!(
        folded
            .iter()
            .all(|plan| matches!(plan, Err(DomainError::ItemExists))),
        "{folded:?}"
    );
    assert!(
        matches!(wrong_kind, Err(DomainError::ItemExists)),
        "an interface of another kind is never imported over: {wrong_kind:?}"
    );
    assert_eq!(before, after);
    Ok(())
}

/// An import from the router's own address is refused; the same import from its neighbour is
/// planned.
///
/// The profile's address is not a loopback one: an import URL naming loopback is refused
/// whatever the router's address is.
#[cfg(unix)]
#[tokio::test]
async fn the_planner_refuses_an_import_url_whose_host_is_the_router_itself() -> TestResult {
    let fixture = Fixture::spawn_local_builder(router(FaultInjection::default())).await?;
    let own = Ipv4Addr::new(198, 51, 100, 7);
    let neighbour = Ipv4Addr::new(198, 51, 100, 8);
    let context = fixture.context_at(own)?;
    let from = |host: Ipv4Addr| {
        TunnelSpec::new(
            TunnelKind::OpenVpn,
            "OpenVPN0".to_owned(),
            SecretString::from(format!("https://{host}/p/profile.ovpn")),
        )
    };

    let other = tunnel::plan_add(&context, &from(neighbour)).await;
    let before = lines_received(&fixture);
    let refused = tunnel::plan_add(&context, &from(own)).await;
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(other.is_ok(), "{other:?}");
    assert!(
        matches!(refused, Err(DomainError::Validation { issues: _ })),
        "{refused:?}"
    );
    assert_eq!(before, after);
    Ok(())
}
