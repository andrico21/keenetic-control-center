//! The VPN servers read of the answers a real router gives: whole configuration nodes, one
//! batch item each, the captured SSTP server node, servers the running configuration lacks
//! as not configured, and secret-named members masked before anything is decoded.
//!
//! Assertions read the serialized status, the shape CLI `--json` and MCP print.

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
    dns,
    vpn_servers::{self, VpnServerChange},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, TraceCapture};

/// The real-shape `show rc sstp-server` fixture.
const SSTP: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-sstp-server.json");

/// The captured SSTP node with `plant` applied, on a default KN-1811 fake whose `service`
/// node is the captured object of service names.
async fn sstp_router(firmware: Firmware, plant: impl FnOnce(&mut Value)) -> TestResult<Fixture> {
    let mut node = serde_json::from_str::<Value>(SSTP)?
        .get("sstp-server")
        .cloned()
        .ok_or("sstp node")?;
    plant(&mut node);
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .rc_fixture("/sstp-server", node)
        .rc_fixture("/service", json!({"sstp-server": true, "ssh": false}));
    Fixture::spawn_builder(builder, None).await
}

/// A secret value planted for one test, built at run time.
fn planted(part: &str) -> String {
    ["PLANTED", part].join("-")
}

/// Todo 22: the captured SSTP node decodes and absent servers read as not configured.
///
/// The status keeps its old fields and gains `configured`, `lcp` and `config` with its
/// users in name order; the captured service object gives the service states, and the
/// whole read is one request.
#[tokio::test]
async fn the_captured_sstp_node_decodes_and_absent_servers_are_not_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = sstp_router(firmware, |_| {}).await?;
        let before = fixture.handle().request_log().len();

        let status = vpn_servers::read_servers(fixture.context()).await?;
        let requests = fixture.handle().request_log();
        fixture.shutdown().await?;

        let root_posts = requests
            .iter()
            .skip(before)
            .filter(|record| record.method().as_str() == "POST" && record.path() == "/rci/")
            .count();
        assert_eq!(root_posts, 1, "one batch");
        let shown = serde_json::to_value(&status)?;
        for (pointer, expected) in [
            ("/sstp/configured", json!(true)),
            ("/sstp/interface", json!("Bridge0")),
            (
                "/sstp/pool-range",
                json!({"begin": "192.0.2.100", "size": "10"}),
            ),
            (
                "/sstp/lcp",
                json!({"echo": {"count": 3_u8, "interval": 30_u8}}),
            ),
            ("/sstp/config/nat", json!(true)),
            ("/sstp/config/pool-start", json!("192.0.2.100")),
            ("/sstp/config/pool-size", json!("10")),
            ("/sstp/config/interface", json!("Bridge0")),
            ("/sstp/config/multi-login", json!(false)),
            ("/sstp/config/session-preempt", json!(false)),
            ("/sstp/config/camouflage", json!(false)),
            (
                "/sstp/config/users/0",
                json!({"name": "user-1", "access": true, "address": "192.0.2.101"}),
            ),
            (
                "/sstp/config/users/2",
                json!({"name": "user-3", "access": false, "address": "192.0.2.103"}),
            ),
            ("/vpn/configured", json!(false)),
            ("/vpn/interface", Value::Null),
            ("/openconnect/configured", json!(false)),
            ("/wireguard_configured", json!(false)),
            ("/wireguard_interfaces", json!([])),
            ("/ipsec_configured", json!(false)),
            ("/ipsec_virtual_ip", json!({})),
            (
                "/services",
                json!([{"name": "ssh", "enabled": false}, {"name": "sstp-server", "enabled": true}]),
            ),
        ] {
            assert_eq!(
                shown.pointer(pointer),
                Some(&expected),
                "{firmware:?} {pointer}"
            );
        }
        assert_eq!(
            shown
                .pointer("/sstp/config/users")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(5),
            "{firmware:?}"
        );
        assert_eq!(
            shown.pointer("/sstp/config/enable"),
            None,
            "not a listed field"
        );
    }
    Ok(())
}

/// Todo 22: the simulator's previous node shapes still decode, and a configured server
/// reads as configured.
#[tokio::test]
async fn the_previous_node_shapes_still_decode() -> TestResult {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .rc_fixture(
            "/vpn-server",
            json!({"interface": {"interface": "Bridge0"}, "pool-range": {"begin": "192.0.2.60", "size": 5_u8}}),
        )
        .rc_fixture("/service", json!([{"name": "vpn-server", "enabled": true}]))
        .rc_fixture("/wireguard-server", json!({"interface": [{"interface": "Wireguard0"}]}))
        .rc_fixture("/crypto", json!({"map": {"VPN1": {"virtual-ip": {"enable": true}}}}));
    let fixture = Fixture::spawn_builder(builder, None).await?;

    let status = vpn_servers::read_servers(fixture.context()).await?;
    fixture.shutdown().await?;

    let shown = serde_json::to_value(&status)?;
    for (pointer, expected) in [
        ("/vpn/configured", json!(true)),
        ("/vpn/interface", json!({"interface": "Bridge0"})),
        (
            "/vpn/pool-range",
            json!({"begin": "192.0.2.60", "size": 5_u8}),
        ),
        ("/vpn/lcp", Value::Null),
        ("/vpn/config", Value::Null),
        (
            "/services",
            json!([{"name": "vpn-server", "enabled": true}]),
        ),
        ("/wireguard_configured", json!(true)),
        (
            "/wireguard_interfaces",
            json!([{"interface": "Wireguard0"}]),
        ),
        ("/ipsec_configured", json!(true)),
        ("/ipsec_virtual_ip", json!({"VPN1": {"enable": true}})),
    ] {
        assert_eq!(shown.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}

/// Todo 22: a planted secret reaches no decoded value, Debug output, error or log line.
///
/// The SSTP node holds a `password` member, one inside the pool, one inside a user's entry
/// and a user whose name is a secret name, kept by name with its own `password` masked; a
/// node answered as a non-object fails with a value-free error that carries no planted text
/// either.
#[tokio::test]
async fn a_planted_secret_reaches_no_decoded_value_error_or_log() -> TestResult {
    let secrets = [
        planted("PW"),
        planted("POOL"),
        planted("USER"),
        planted("TOKEN"),
    ];
    let capture = TraceCapture::install();
    let fixture = sstp_router(Firmware::V5_1, |node| {
        let [password, pool, user, token] = secrets.clone();
        if let Some(object) = node.as_object_mut() {
            drop(object.insert("password".to_owned(), json!(password)));
        }
        if let Some(range) = node
            .pointer_mut("/pool-range")
            .and_then(Value::as_object_mut)
        {
            drop(range.insert("password".to_owned(), json!(pool)));
        }
        if let Some(entry) = node
            .pointer_mut("/config/users/user-1")
            .and_then(Value::as_object_mut)
        {
            drop(entry.insert("password".to_owned(), json!(user)));
        }
        if let Some(users) = node
            .pointer_mut("/config/users")
            .and_then(Value::as_object_mut)
        {
            drop(users.insert(
                "token".to_owned(),
                json!({"access": true, "address": "192.0.2.150", "password": token}),
            ));
        }
    })
    .await?;
    let status = vpn_servers::read_servers(fixture.context()).await?;
    fixture.shutdown().await?;
    let non_object = planted("NODE");
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .rc_fixture("/oc-server", json!(non_object));
    let odd = Fixture::spawn_builder(builder, None).await?;
    let refused = vpn_servers::read_servers(odd.context()).await;
    odd.shutdown().await?;

    let shown = serde_json::to_string(&status)?;
    let debug = format!("{status:?}");
    let listed = serde_json::to_value(&status)?;
    let users = listed
        .pointer("/sstp/config/users")
        .and_then(Value::as_array);
    assert_eq!(users.map(Vec::len), Some(6), "the user named token is kept");
    assert!(
        users.is_some_and(|rows| rows
            .iter()
            .any(|row| row.get("name") == Some(&json!("token")))),
        "the name token is listed"
    );
    let error = refused.err().ok_or("a non-object node is refused")?;
    let texts = [
        shown,
        debug,
        error.to_string(),
        format!("{error:?}"),
        capture.text()?,
    ];
    for secret in secrets.iter().chain([&non_object]) {
        for text in &texts {
            assert!(!text.contains(secret.as_str()), "{secret} leaked");
        }
    }
    assert!(
        matches!(error, kcc_domain::DomainError::UnreadableAnswer(_)),
        "{error:?}"
    );
    Ok(())
}

/// Todo 22: a user whose NAME looks like a secret name is kept.
///
/// The names are the ones a masker keyed on names would swallow; the status, the CLI, MCP
/// and Web tests share them.
#[tokio::test]
async fn users_with_secret_looking_names_are_kept_by_name() -> TestResult {
    let names = [
        "secretary",
        "bob-key",
        "upskill",
        "pin",
        "token",
        "key",
        "community",
    ];
    let fixture = sstp_router(Firmware::V5_1, |node| {
        if let Some(users) = node
            .pointer_mut("/config/users")
            .and_then(Value::as_object_mut)
        {
            for (index, name) in names.iter().enumerate() {
                let address = format!("198.51.100.{}", index.saturating_add(10));
                drop(users.insert(
                    (*name).to_owned(),
                    json!({"access": true, "address": address}),
                ));
            }
        }
    })
    .await?;
    let status = vpn_servers::read_servers(fixture.context()).await?;
    fixture.shutdown().await?;

    let shown = serde_json::to_value(&status)?;
    let rows = shown
        .pointer("/sstp/config/users")
        .and_then(Value::as_array)
        .ok_or("users")?;
    for (index, name) in names.iter().enumerate() {
        let address = format!("198.51.100.{}", index.saturating_add(10));
        assert!(
            rows.contains(&json!({"name": name, "access": true, "address": address})),
            "{name} listed: {rows:?}"
        );
    }
    assert_eq!(
        rows.len(),
        12,
        "the five captured users and the seven added"
    );
    Ok(())
}

/// Todo 22: a user entry with secret-named members is kept by name.
///
/// Its member values appear nowhere.
#[tokio::test]
async fn a_user_with_secret_members_is_kept_and_the_members_are_masked() -> TestResult {
    let secrets = [planted("MEMBER-PW"), planted("MEMBER-PSK")];
    let capture = TraceCapture::install();
    let fixture = sstp_router(Firmware::V5_1, |node| {
        let [password, psk] = secrets.clone();
        if let Some(entry) = node
            .pointer_mut("/config/users/user-1")
            .and_then(Value::as_object_mut)
        {
            drop(entry.insert("password".to_owned(), json!(password)));
            drop(entry.insert("preshared-key".to_owned(), json!(psk)));
        }
    })
    .await?;
    let status = vpn_servers::read_servers(fixture.context()).await?;
    fixture.shutdown().await?;

    let shown = serde_json::to_value(&status)?;
    assert_eq!(
        shown.pointer("/sstp/config/users/0"),
        Some(&json!({"name": "user-1", "access": true, "address": "192.0.2.101"}))
    );
    let texts = [shown.to_string(), format!("{status:?}"), capture.text()?];
    for secret in &secrets {
        for text in &texts {
            assert!(!text.contains(secret.as_str()), "{secret} leaked");
        }
    }
    Ok(())
}

/// Todo 51: server interface and pool changes verify against the captured shapes.
///
/// `interface` is a string and `pool-range.size` text; a router that keeps another value
/// still fails the change on that field.
#[tokio::test]
async fn an_applied_interface_or_pool_change_verifies_on_the_captured_shapes() -> TestResult {
    let interface = |name: &str| VpnServerChange::SstpInterface {
        interface: name.to_owned(),
    };
    let pool = |begin: &str| VpnServerChange::SstpPool {
        begin: begin.to_owned(),
        size: Some(10),
    };
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        for change in [
            interface("Bridge0"),
            pool("192.0.2.100"),
            VpnServerChange::OpenConnectInterface {
                interface: "Bridge0".to_owned(),
            },
            VpnServerChange::OpenConnectPool {
                begin: "192.0.2.120".to_owned(),
                size: Some(10),
            },
        ] {
            let planned = vpn_servers::plan_change(fixture.context(), &change)?;
            drop(
                changes
                    .apply_cli(vpn_servers::change_request(&planned)?)
                    .await
                    .map_err(|error| format!("{firmware:?} {change:?}: {error}"))?,
            );
        }
        drop(changes);
        fixture.shutdown().await?;

        for (change, field) in [
            (interface("Bridge1"), "/sstp-server/interface"),
            (pool("192.0.2.150"), "/sstp-server/pool-range"),
        ] {
            let captured = serde_json::from_str::<Value>(SSTP)?
                .get("sstp-server")
                .cloned()
                .ok_or("sstp node")?;
            let faults = FaultInjection::default()
                .silent_noop_path("parse")
                .rc_override("/sstp-server", captured);
            let kept = Fixture::spawn_with_faults(firmware, faults).await?;
            let planned = vpn_servers::plan_change(kept.context(), &change)?;
            let mut writes = kept.changes().await?;
            let outcome = writes
                .apply_cli(vpn_servers::change_request(&planned)?)
                .await;
            drop(writes);
            kept.shutdown().await?;
            assert!(
                matches!(&outcome, Err(WorkflowError::VerificationFailed { field: failed }) if failed == field),
                "{firmware:?} {field}: {outcome:?}"
            );
        }
    }
    Ok(())
}

/// Todo 22: the DNS read survives the roots a router without `NextDNS` or FQDN object groups
/// lacks: they read as absent instead of failing the read.
#[tokio::test]
async fn the_dns_read_treats_roots_the_router_lacks_as_absent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let configuration = dns::read_configuration(fixture.context()).await?;
        fixture.shutdown().await?;

        assert_eq!(configuration.nextdns, None, "{firmware:?}");
        assert_eq!(configuration.object_group, None, "{firmware:?}");
        assert!(configuration.ip.is_some(), "{firmware:?}");
    }
    Ok(())
}
