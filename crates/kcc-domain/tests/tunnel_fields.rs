//! Every field rule of a new tunnel connection is the planner's: a value no router would take is
//! refused before any request, on every surface alike.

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

use kcc_domain::{
    DomainError,
    vpn_clients::tunnel::{
        self, TunnelKind,
        add::TunnelAddError,
        spec::{TunnelField, TunnelSpec},
    },
};
use secrecy::SecretString;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    tunnel_support::{add, gre, lines_received, pptp},
};

/// A spec that breaks a rule and the field the rule names.
type Case = (&'static str, TunnelSpec, TunnelField);

/// The PPP connections that break a rule.
fn ppp_cases() -> Vec<Case> {
    let long = "x".repeat(65);
    vec![
        (
            "a name without the kind's prefix",
            pptp("Gre0"),
            TunnelField::Id,
        ),
        ("a name without a number", pptp("PPTP"), TunnelField::Id),
        (
            "a name in another letter case",
            pptp("pptp0"),
            TunnelField::Id,
        ),
        (
            "a name that is a second command",
            pptp("PPTP0 up"),
            TunnelField::Id,
        ),
        (
            "an OpenVPN profile that is a host name, not an address",
            {
                let mut spec = pptp("OpenVPN0");
                spec.kind = TunnelKind::OpenVpn;
                spec
            },
            TunnelField::Url,
        ),
        (
            "a server that is a second command",
            {
                let mut spec = pptp("PPTP0");
                spec.peer = SecretString::from("host;no interface Bridge0");
                spec
            },
            TunnelField::Peer,
        ),
        (
            "a PPP connection without a login",
            {
                let mut spec = pptp("PPTP0");
                spec.login = None;
                spec
            },
            TunnelField::Login,
        ),
        (
            "a PPP connection without a password",
            {
                let mut spec = pptp("PPTP0");
                spec.password = None;
                spec
            },
            TunnelField::Password,
        ),
        (
            "a password with a line break",
            {
                let mut spec = pptp("PPTP0");
                spec.password = Some(SecretString::from("a\nno interface Bridge0"));
                spec
            },
            TunnelField::Password,
        ),
        (
            "a description over 64 bytes",
            {
                let mut spec = pptp("PPTP0");
                spec.description = Some(long);
                spec
            },
            TunnelField::Description,
        ),
        (
            "a tunnel source on a PPP connection",
            {
                let mut spec = pptp("PPTP0");
                spec.source = Some("192.0.2.5".to_owned());
                spec
            },
            TunnelField::Source,
        ),
        (
            "a PPP connection through a name that is a second command",
            {
                let mut spec = pptp("PPTP0");
                spec.via = Some("Bridge0;up".to_owned());
                spec
            },
            TunnelField::Via,
        ),
    ]
}

/// The PPP connections whose field is over its bound.
fn bound_cases() -> Vec<Case> {
    vec![
        (
            "a password over 128 bytes",
            {
                let mut spec = pptp("PPTP0");
                spec.password = Some(SecretString::from("x".repeat(129)));
                spec
            },
            TunnelField::Password,
        ),
        (
            "a server over 253 bytes",
            {
                let mut spec = pptp("PPTP0");
                spec.peer = SecretString::from("x".repeat(254));
                spec
            },
            TunnelField::Peer,
        ),
        (
            "a login over 64 bytes",
            {
                let mut spec = pptp("PPTP0");
                spec.login = Some("x".repeat(65));
                spec
            },
            TunnelField::Login,
        ),
        (
            "a name with too many digits",
            pptp("PPTP1234567"),
            TunnelField::Id,
        ),
    ]
}

/// The IP tunnels that break a rule.
fn tunnel_cases() -> Vec<Case> {
    vec![
        (
            "a tunnel to a name, not an address",
            {
                let mut spec = gre("Gre0");
                spec.peer = SecretString::from("example.test");
                spec
            },
            TunnelField::Peer,
        ),
        (
            "a tunnel with a login",
            {
                let mut spec = gre("Gre0");
                spec.login = Some("user-5".to_owned());
                spec
            },
            TunnelField::Login,
        ),
        (
            "a tunnel address that is not IPv4",
            {
                let mut spec = gre("Gre0");
                spec.address = Some(("2001:db8::1".to_owned(), "255.255.255.0".to_owned()));
                spec
            },
            TunnelField::Address,
        ),
        (
            "a mask that is not ones then zeros",
            {
                let mut spec = gre("Gre0");
                spec.address = Some(("192.0.2.1".to_owned(), "255.0.255.0".to_owned()));
                spec
            },
            TunnelField::Mask,
        ),
        (
            "an EoIP tunnel without a number",
            {
                let mut spec = gre("EoIP0");
                spec.kind = TunnelKind::Eoip;
                spec
            },
            TunnelField::EoipId,
        ),
        (
            "a number on a GRE tunnel",
            {
                let mut spec = gre("Gre0");
                spec.eoip_id = Some(7);
                spec
            },
            TunnelField::EoipId,
        ),
    ]
}

/// Every field rule is the planner's, so no surface sends a line for a field a router would
/// refuse.
#[tokio::test]
async fn a_field_that_breaks_a_rule_is_refused_before_any_request() -> TestResult {
    let cases = [ppp_cases(), bound_cases(), tunnel_cases()].concat();
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (what, spec, field) in &cases {
            assert!(spec.invalid_fields().contains(field), "{what}");
            let outcome = add(&fixture, spec).await?;
            assert!(
                matches!(
                    &outcome,
                    Err(TunnelAddError::Domain(DomainError::Validation { issues })) if !issues.is_empty()
                ),
                "{firmware:?} {what}: {outcome:?}"
            );
            let planned = tunnel::plan_add(fixture.context(), spec).await;
            assert!(
                matches!(planned, Err(DomainError::Validation { issues: _ })),
                "{what}"
            );
        }
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;
        assert_eq!(sent, Vec::<String>::new(), "{firmware:?}");
    }
    Ok(())
}

/// The longest values the rules allow are planned, so a rule that tightens is caught as one
/// that loosens is.
#[tokio::test]
async fn the_longest_values_a_rule_allows_are_planned() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    let mut spec = pptp("PPTP123456");
    spec.password = Some(SecretString::from("x".repeat(128)));
    spec.peer = SecretString::from("x".repeat(253));
    spec.login = Some("x".repeat(64));
    spec.description = Some("x".repeat(64));

    let planned = tunnel::plan_add(fixture.context(), &spec).await;
    fixture.shutdown().await?;

    assert!(planned.is_ok(), "{:?}", planned.err());
    Ok(())
}
