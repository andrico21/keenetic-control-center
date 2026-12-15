//! Adding a tunnel connection: built down and read back, then brought up, with every field
//! checked before anything is sent.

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

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_clients::tunnel::{self, TunnelKind, add::TunnelAddError},
};
use kcc_testkit::model::{Firmware, Model};

use crate::{
    support::{Fixture, PROFILES, TestResult},
    tunnel_support::{add, far_end, gre, lines_received, listed, password, pptp, requests, server},
};

/// A connection is built down by one change, read back, and brought up by a second one.
#[tokio::test]
async fn a_connection_is_built_down_and_verified_before_it_is_brought_up() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut spec = pptp("PPTP0");
        spec.enabled = true;

        let outcome = add(&fixture, &spec).await?;
        let sent = requests(&fixture);
        let rows = tunnel::read(fixture.context()).await?;
        fixture.shutdown().await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let [build, enable] = sent.as_slice() else {
            return Err(format!("{firmware:?}: two changes, not {sent:?}").into());
        };
        assert_eq!(build.len(), 4, "{build:?}");
        assert_eq!(build.first().map(String::as_str), Some("interface PPTP0"));
        assert!(build.iter().all(|line| !line.ends_with(" up")), "{build:?}");
        assert_eq!(enable, &["interface PPTP0 up".to_owned()]);
        let [row] = rows.as_slice() else {
            return Err("one connection".into());
        };
        assert_eq!(row.kind, TunnelKind::Pptp);
        assert!(row.up && row.peer_set && row.password_set, "{row:?}");
        assert_eq!(row.login.as_deref(), Some("user-5"));
    }
    Ok(())
}

/// A connection that is not asked to come up is left down, after one change.
#[tokio::test]
async fn a_connection_that_is_not_asked_to_come_up_is_left_down() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;

    let outcome = add(&fixture, &pptp("PPTP0")).await?;
    let sent = requests(&fixture);
    let rows = tunnel::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(rows.iter().all(|row| !row.up), "{rows:?}");
    Ok(())
}

/// A name the router already has, up to letter case and leading zeros, is refused.
///
/// Nothing is sent: a router that folds the spellings would overwrite the interface.
#[tokio::test]
async fn a_name_the_router_already_has_is_refused_in_any_spelling() -> TestResult {
    for (existing, wanted) in [
        ("PPTP1", "PPTP1"),
        ("PPTP1", "PPTP01"),
        ("PPTP01", "PPTP1"),
        ("PPTP7", "PPTP007"),
    ] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        assert!(fixture.handle().configure(&format!("interface {existing}")));
        let before = lines_received(&fixture);

        let outcome = add(&fixture, &pptp(wanted)).await?;
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(
                outcome,
                Err(TunnelAddError::Domain(DomainError::ItemExists))
            ),
            "{existing} {wanted}: {outcome:?}"
        );
        assert_eq!(sent, before, "{existing} {wanted}");
    }
    Ok(())
}

/// The interface a connection goes through must be listed with the router's exact spelling.
#[tokio::test]
async fn an_interface_to_go_through_must_be_listed_with_its_exact_spelling() -> TestResult {
    for (via, listed_exactly) in [
        ("Bridge0", true),
        ("bridge0", false),
        ("0", false),
        ("Bridge99", false),
    ] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let mut spec = pptp("PPTP0");
        spec.via = Some(via.to_owned());

        let outcome = add(&fixture, &spec).await?;
        let made = listed(&fixture).await?;
        fixture.shutdown().await?;

        assert_eq!(outcome.is_ok(), listed_exactly, "{via}: {outcome:?}");
        assert_eq!(made.is_empty(), !listed_exactly, "{via}: {made:?}");
    }
    Ok(())
}

/// An IP tunnel needs commands the 5.1 manual documents and a KN-1811 lacks.
///
/// It is refused before any request there, and made where the catalog has them (a KN-1811 on
/// 4.3, whose catalog carries no probe, and another model on 5.1).
#[tokio::test]
async fn an_ip_tunnel_is_refused_where_the_router_lacks_its_commands_and_made_where_it_has_them()
-> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let outcome = add(&fixture, &gre("Gre0")).await?;
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;
        if firmware == Firmware::V5_1 {
            assert!(
                matches!(
                    outcome,
                    Err(TunnelAddError::Domain(DomainError::Validation {
                        issues: _
                    }))
                ),
                "{firmware:?}: {outcome:?}"
            );
            assert_eq!(sent, Vec::<String>::new(), "{firmware:?}");
        } else {
            assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        }
    }
    let fixture = Fixture::spawn_model(Model::Kn1010).await?;
    let mut spec = gre("Gre0");
    spec.address = Some(("192.0.2.1".to_owned(), "255.255.255.252".to_owned()));
    let outcome = add(&fixture, &spec).await?;
    let rows = tunnel::read(fixture.context()).await?;
    fixture.shutdown().await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    let [row] = rows.as_slice() else {
        return Err("one tunnel".into());
    };
    assert_eq!(row.kind, TunnelKind::Gre);
    assert_eq!(row.source.as_deref(), Some("192.0.2.5"));
    assert!(row.peer_set && !row.up, "{row:?}");
    Ok(())
}

/// An `EoIP` tunnel carries its number.
#[tokio::test]
async fn an_eoip_tunnel_carries_its_number() -> TestResult {
    let fixture = Fixture::spawn_model(Model::Kn1010).await?;
    let mut spec = gre("EoIP0");
    spec.kind = TunnelKind::Eoip;
    spec.eoip_id = Some(42);

    let outcome = add(&fixture, &spec).await?;
    let rows = tunnel::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(rows.first().and_then(|row| row.eoip_id), Some(42));
    Ok(())
}

/// The server, the far end and the password appear in no printable form of a spec, a plan, a
/// read or an error.
#[tokio::test]
async fn the_server_and_the_password_appear_in_no_printable_form() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let spec = pptp("PPTP0");
    let plan = tunnel::plan_add(fixture.context(), &spec).await?;
    let outcome = add(&fixture, &spec).await?;
    let rows = tunnel::read(fixture.context()).await?;
    let refused = add(&fixture, &spec).await?;
    let sent = format!("{:?}", fixture.handle().request_log());
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    for text in [
        format!("{spec:?}"),
        format!("{plan:?}"),
        serde_json::to_string(&plan.requests)?,
        format!("{rows:?}"),
        serde_json::to_string(&rows)?,
        format!("{refused:?}"),
    ] {
        assert!(!text.contains(&server()), "{text}");
        assert!(!text.contains(&password()), "{text}");
    }
    assert!(
        !sent.contains(&server()),
        "the log shows a placeholder for the server's line"
    );
    assert!(!sent.contains(&password()));
    assert!(!format!("{:?}", gre("Gre0")).contains(&far_end()));
    Ok(())
}

/// Only a tunnel address makes the addition a management change.
///
/// A connection that does not exist yet carries nothing kcc is connected through: its addition
/// is a write, on a router whose own connection cannot be placed too. An address of the tunnel's
/// own interface can overlap a segment.
#[tokio::test]
async fn only_a_tunnel_address_makes_the_addition_a_management_change() -> TestResult {
    let unreached = Fixture::spawn_unreached(Firmware::V5_1).await?;
    let plain = tunnel::plan_add(unreached.context(), &pptp("PPTP0")).await?;
    unreached.shutdown().await?;
    assert_eq!(
        (plain.risk, plain.permission),
        (Risk::Write, Permission::Write)
    );

    let fixture = Fixture::spawn_model(Model::Kn1010).await?;
    let mut spec = gre("Gre0");
    let without = tunnel::plan_add(fixture.context(), &spec).await?;
    spec.address = Some(("192.0.2.1".to_owned(), "255.255.255.252".to_owned()));
    let with = tunnel::plan_add(fixture.context(), &spec).await?;
    fixture.shutdown().await?;
    assert_eq!((without.risk, with.risk), (Risk::Write, Risk::Management));
    assert_eq!(
        (without.permission, with.permission),
        (Permission::Write, Permission::Write)
    );
    Ok(())
}

/// An addition reads the connections beside it back too: the plan holds a read-back that each
/// connection the router lists is still configured, so a router that drops a neighbour with the
/// change fails it.
#[tokio::test]
async fn an_addition_is_read_back_against_the_connections_beside_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in ["interface PPTP1", "interface L2TP3"] {
            assert!(fixture.handle().configure(line));
        }

        let plan = tunnel::plan_add(fixture.context(), &pptp("PPTP0")).await?;
        fixture.shutdown().await?;

        let kept = plan
            .verify
            .iter()
            .filter(|check| format!("{:?}", check.predicate) == "Some(ConfigCommand)")
            .map(|check| check.expected.clone())
            .collect::<Vec<_>>();
        for neighbour in ["PPTP1", "L2TP3"] {
            assert!(
                kept.contains(&serde_json::json!(["interface", neighbour])),
                "{firmware:?}: {neighbour} is read back in {kept:?}"
            );
        }
    }
    Ok(())
}

/// The server, the far end and the password are read back as stored: the plan holds one
/// stored-and-different read-back for each, named by the words before the value and never by the
/// value.
#[tokio::test]
async fn the_server_the_far_end_and_the_password_are_read_back_as_stored() -> TestResult {
    let ppp = Fixture::spawn(Firmware::V5_1).await?;
    let for_ppp = tunnel::plan_add(ppp.context(), &pptp("PPTP0")).await?;
    ppp.shutdown().await?;
    let ip = Fixture::spawn_model(Model::Kn1010).await?;
    let for_ip = tunnel::plan_add(ip.context(), &gre("Gre0")).await?;
    ip.shutdown().await?;

    for (plan, stored) in [
        (
            &for_ppp,
            [
                "interface PPTP0 peer",
                "interface PPTP0 authentication password",
            ]
            .as_slice(),
        ),
        (&for_ip, ["interface Gre0 tunnel destination"].as_slice()),
    ] {
        let replaced = plan
            .verify
            .iter()
            .filter(|check| format!("{:?}", check.predicate) == "Some(ConfigSecretReplaced)")
            .map(|check| check.field.as_str())
            .collect::<Vec<_>>();
        assert_eq!(replaced, stored);
    }
    Ok(())
}
