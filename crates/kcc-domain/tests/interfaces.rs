//! Interface-domain integration coverage.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::std_instead_of_alloc,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use core::net::IpAddr;
use std::collections::{BTreeMap, BTreeSet};

use kcc_app::{
    permissions::Permission,
    saved_state::{self, SavedState},
    workflow::WorkflowError,
};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    configuration::{self, SafetyMode, bracket::guarded},
    interfaces,
    interfaces::ManagementVerdict,
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, bracket::Recovery};

#[test]
fn direct_origin_address_classifies_isp_and_excludes_other_interfaces() -> TestResult {
    let interfaces =
        serde_json::from_value::<BTreeMap<String, interfaces::Interface>>(serde_json::json!({
            "ISP":{"id":"ISP","type":"GigabitEthernet","address":"203.0.113.11"},
            "WifiMaster1/AccessPoint0":{"id":"WifiMaster1/AccessPoint0","type":"AccessPoint"}
        }))?;
    let hosts = BTreeSet::from(["203.0.113.11".parse::<IpAddr>()?]);
    let isp = ObjectName::try_from("ISP".to_owned())?;
    let access_point = ObjectName::try_from("WifiMaster1/AccessPoint0".to_owned())?;

    let isp_verdict = interfaces::management::classify_direct(&isp, &hosts, &interfaces);
    let access_point_verdict =
        interfaces::management::classify_direct(&access_point, &hosts, &interfaces);

    assert_eq!(isp_verdict, ManagementVerdict::Management);
    assert_eq!(access_point_verdict, ManagementVerdict::NotManagement);
    Ok(())
}

/// C-05: a known owner decides names the router does not list, and its alias stays the owner.
///
/// A connection that does not exist yet carries nothing; another spelling of the owner's
/// name is still the owner; with no owner nothing is decided.
#[test]
fn a_known_owner_decides_unlisted_names_but_not_its_aliases() -> TestResult {
    let interfaces = serde_json::from_value::<BTreeMap<String, interfaces::Interface>>(
        serde_json::json!({
            "GigabitEthernet1":{"id":"GigabitEthernet1","interface-name":"ISP","address":"203.0.113.11"}
        }),
    )?;
    let owned = BTreeSet::from(["203.0.113.11".parse::<IpAddr>()?]);
    let unowned = BTreeSet::from(["198.51.100.4".parse::<IpAddr>()?]);

    for (name, hosts, expected) in [
        ("PPPoE9", &owned, ManagementVerdict::NotManagement),
        ("isp", &owned, ManagementVerdict::Management),
        ("PPPoE9", &unowned, ManagementVerdict::Unknown),
    ] {
        let object = ObjectName::try_from(name.to_owned())?;
        let verdict = interfaces::management::classify_direct(&object, hosts, &interfaces);
        assert_eq!(verdict, expected, "{name}");
    }
    Ok(())
}

/// C-04: a generic interface read drops the credential blobs `show interface` carries
/// under `authentication` and `ns3`; only which credentials are stored remains.
#[test]
fn interface_reads_drop_credential_blobs() -> TestResult {
    let [password, psk, other] = [1_u8, 2, 3].map(|index| format!("{}{index}", "QUJD".repeat(6)));
    let interfaces =
        serde_json::from_value::<BTreeMap<String, interfaces::Interface>>(serde_json::json!({
            "PPPoE0": {"id": "PPPoE0", "mtu": 1_492_u16,
                "authentication": {"identity": "user1", "password": {"ns3": password}}},
            "WifiMaster0/AccessPoint0": {"id": "WifiMaster0/AccessPoint0",
                "authentication": {"wpa-psk": {"ns3": psk}}, "extra": {"ns3": other}}
        }))?;
    let printed = serde_json::to_string(&interfaces)?;
    for blob in [&password, &psk, &other] {
        assert!(!printed.contains(blob.as_str()), "{blob} leaks: {printed}");
    }
    assert_eq!(
        interfaces
            .get("PPPoE0")
            .and_then(|interface| interface.extra.get("authentication")),
        Some(&serde_json::json!({"identity": true, "password": true})),
        "presence only"
    );
    assert_eq!(
        interfaces
            .get("PPPoE0")
            .and_then(|interface| interface.extra.get("mtu")),
        Some(&serde_json::json!(1_492_u16)),
        "other fields stay"
    );
    Ok(())
}

/// C-05: only a decided "another interface carries kcc" verdict is a plain write.
#[test]
fn only_a_decided_other_interface_is_a_plain_write() {
    for (verdict, expected) in [
        (ManagementVerdict::Management, Risk::Management),
        (ManagementVerdict::Unknown, Risk::Management),
        (ManagementVerdict::NotManagement, Risk::Write),
    ] {
        assert_eq!(verdict.risk(), expected, "{verdict:?}");
    }
}

use crate::support::{Fixture, PROFILES, TestResult};

#[tokio::test]
async fn slash_name_read_uses_root_post() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let name = ObjectName::try_from("WifiMaster1/AccessPoint0".to_owned())?;

        let interface = interfaces::read_interface(fixture.context(), &name).await?;

        assert_eq!(interface.id.as_deref(), Some(name.as_str()));
        let records = fixture.handle().request_log();
        assert!(
            records
                .iter()
                .any(|record| { record.method().as_str() == "POST" && record.path() == "/rci/" })
        );
        assert!(
            !records
                .iter()
                .any(|record| record.path().contains("/AccessPoint0"))
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn management_down_plans_carry_management_risk() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (interface, verdict) in [
            ("Bridge0", ManagementVerdict::Unknown),
            ("ISP", ManagementVerdict::Management),
        ] {
            let name = ObjectName::try_from(interface.to_owned())?;
            let operation = interfaces::plan_down(fixture.context(), &name, verdict)?;
            assert_eq!(operation.risk, Risk::Management, "{name}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn bridge_topology_detection_finds_management_bridge() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let name = ObjectName::try_from("Bridge0".to_owned())?;

        let verdict = interfaces::detect_management(fixture.context(), &name).await?;

        assert_eq!(verdict, ManagementVerdict::Management);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn bridge_down_applies_unsaved_without_arming_or_saving() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let startup = fixture.handle().startup_config_text();
        let name = ObjectName::try_from("Bridge0".to_owned())?;
        let operation =
            interfaces::plan_down(fixture.context(), &name, ManagementVerdict::Unknown)?;
        let mut changes = fixture.changes().await?;

        let result = interfaces::apply(&mut changes, &name, &operation).await?;

        assert!(result.unsaved);
        assert!(
            !fixture
                .handle()
                .request_log()
                .iter()
                .filter_map(|record| record.command())
                .any(|command| command.starts_with("system ")),
            "the surface owns the recovery timer"
        );
        let interface = interfaces::read_interface(fixture.context(), &name).await?;
        assert_eq!(interface.state.as_deref(), Some("down"));
        let last_change = configuration::read_last_change(fixture.context()).await?;
        assert_eq!(
            saved_state::read(&fixture.context().client).await,
            SavedState::Unsaved
        );
        assert_eq!(
            last_change
                .fail_safe
                .as_ref()
                .map(configuration::FailSafeState::armed),
            Some(false)
        );
        assert_eq!(fixture.handle().startup_config_text(), startup);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn unarmed_fail_safe_refuses_the_bracketed_change_unsent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().fail_safe_arm_noop(true),
        )
        .await?;
        let name = ObjectName::try_from("Bridge0".to_owned())?;
        let operation =
            interfaces::plan_down(fixture.context(), &name, ManagementVerdict::Unknown)?;
        let mut changes = fixture.changes().await?;

        let refused = guarded(
            &mut changes,
            fixture.context(),
            SafetyMode::Router,
            Permission::Write,
            || true,
            async |bracketed, _router| {
                interfaces::apply(bracketed, &name, &operation)
                    .await
                    .map(|applied| (applied, true))
            },
        )
        .await;

        let failure = refused.err().ok_or("the unarmed bracket was refused")?;
        assert_eq!(
            failure.fate(),
            None,
            "the disarm after the failed arm closed it"
        );
        assert!(
            matches!(
                DomainError::from(failure.into_source()),
                DomainError::Workflow(WorkflowError::VerificationFailed { field })
                    if field == "/fail-safe"
            ),
            "the refusal names the unarmed fail-safe"
        );
        let log = fixture.handle().request_log();
        let arm_attempt = log
            .iter()
            .position(|record| record.command() == Some(Recovery::FailSafeTimer.arm()))
            .ok_or("the fail-safe arming command was not sent")?;
        let read_back = log
            .iter()
            .rposition(|record| record.path().contains("last-change"))
            .ok_or("the fail-safe state was not read back")?;
        assert!(arm_attempt < read_back, "arming precedes its read-back");
        assert_eq!(read_back + 1, log.len(), "nothing follows the read-back");
        assert!(
            !log.iter()
                .any(|record| record.command() == Some("interface Bridge0 down")),
            "the risky change was never sent"
        );
        let interface = interfaces::read_interface(fixture.context(), &name).await?;
        assert_ne!(interface.state.as_deref(), Some("down"));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The real-shape `show interface` fixture.
const SHOWN: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The members of a router interface that hold a secret, as the router names them.
const SECRET_MEMBERS: [&str; 6] = [
    "private-key",
    "preshared-key",
    "psk",
    "secret",
    "token",
    "obfs-key",
];

/// A key-like value made at run time from `seed`.
fn keylike(seed: &str) -> String {
    format!("{}=", seed.repeat(10))
}

/// Plants a value under every name of [`SECRET_MEMBERS`] in the object at `pointer` of
/// `shown`, and returns the values.
fn plant(shown: &mut serde_json::Value, pointer: &str) -> TestResult<Vec<String>> {
    let members = shown
        .pointer_mut(pointer)
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("a planted holder")?;
    Ok(SECRET_MEMBERS
        .iter()
        .map(|name| {
            let value = format!("PLANTED-{pointer}-{name}");
            drop(members.insert((*name).to_owned(), serde_json::json!(value)));
            value
        })
        .collect())
}

/// Stack review S1 and todo 37: a generic interface read shows the WireGuard public keys
/// whole and no secret-named member, on both firmware profiles.
///
/// Key-like values planted as the public key of the router's own `wireguard` member and
/// of its peer read whole, and secret values under the six secret member names of that
/// member, of the peer, of another interface and of an unknown subtree appear in no
/// serialisation or debug print of `read_interfaces` and `read_interface`; each
/// secret-named member reads as `<redacted>`, and the members that name no secret stay.
#[tokio::test]
async fn interface_reads_show_no_key_and_no_secret_named_member() -> TestResult {
    let (router_key, peer_key) = (keylike("+rt9"), keylike("+pr9"));
    let mut shown: serde_json::Value = serde_json::from_str(SHOWN)?;
    drop(
        shown
            .pointer_mut("/Bridge0")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("the bridge")?
            .insert("x-unknown".to_owned(), serde_json::json!({"inner": {}})),
    );
    let mut secrets = Vec::new();
    for pointer in [
        "/Wireguard0/wireguard",
        "/Wireguard0/wireguard/peer/0",
        "/Bridge0",
        "/Bridge0/x-unknown/inner",
    ] {
        secrets.extend(plant(&mut shown, pointer)?);
    }
    for (pointer, key) in [
        ("/Wireguard0/wireguard", &router_key),
        ("/Wireguard0/wireguard/peer/0", &peer_key),
    ] {
        drop(
            shown
                .pointer_mut(pointer)
                .and_then(serde_json::Value::as_object_mut)
                .ok_or("a key holder")?
                .insert("public-key".to_owned(), serde_json::json!(key)),
        );
    }
    let name = ObjectName::try_from("Wireguard0".to_owned())?;
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("interface", shown.clone())]).await?;

        let all = interfaces::read_interfaces(fixture.context()).await?;
        let one = interfaces::read_interface(fixture.context(), &name).await?;

        let printed = format!(
            "{}{all:?}{}{one:?}",
            serde_json::to_string(&all)?,
            serde_json::to_string(&one)?
        );
        for value in &secrets {
            assert!(!printed.contains(value.as_str()), "{firmware:?}: {value}");
        }
        for tunnel in [
            serde_json::to_value(&one)?,
            serde_json::to_value(all.get("Wireguard0").ok_or("Wireguard0")?)?,
        ] {
            for (pointer, expected) in [
                ("/wireguard/public-key", serde_json::json!(router_key)),
                ("/wireguard/peer/0/public-key", serde_json::json!(peer_key)),
                ("/wireguard/private-key", serde_json::json!("<redacted>")),
                (
                    "/wireguard/peer/0/preshared-key",
                    serde_json::json!("<redacted>"),
                ),
                (
                    "/wireguard/peer/0/obfs-key",
                    serde_json::json!("<redacted>"),
                ),
            ] {
                assert_eq!(
                    tunnel.pointer(pointer),
                    Some(&expected),
                    "{pointer}: {tunnel}"
                );
            }
            assert!(
                tunnel.pointer("/wireguard/listen-port").is_some(),
                "{tunnel}"
            );
        }
        let bridge = serde_json::to_value(all.get("Bridge0").ok_or("Bridge0")?)?;
        assert_eq!(
            bridge.pointer("/token"),
            Some(&serde_json::json!("<redacted>"))
        );
        assert_eq!(
            bridge.pointer("/x-unknown/inner/secret"),
            Some(&serde_json::json!("<redacted>")),
            "{bridge}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Stack review S1 and todo 37: the older firmware's flat shape shows the public keys whole.
///
/// The key sits beside the connection's own members and the peers are an object keyed by
/// their public key: both keys are shown whole, the peers stay listed under them, and no
/// secret is shown.
#[test]
fn the_flat_shape_shows_the_public_keys_whole_and_no_secret() -> TestResult {
    let (router_key, peer_key) = (keylike("+rt9"), keylike("+pr9"));
    let planted = format!("PLANTED-{}", SECRET_MEMBERS.join("-"));
    let interfaces =
        serde_json::from_value::<BTreeMap<String, interfaces::Interface>>(serde_json::json!({
            "Wireguard0": {"id": "Wireguard0", "type": "Wireguard", "public-key": router_key,
                "private-key": planted, "listen-port": "51820",
                "peers": {peer_key.clone(): {"public-key": peer_key, "preshared-key": planted,
                    "comment": "peer-1"}}}
        }))?;

    let printed = format!("{}{interfaces:?}", serde_json::to_string(&interfaces)?);

    assert!(
        !printed.contains(planted.as_str()),
        "a secret leaks: {printed}"
    );
    let tunnel = serde_json::to_value(interfaces.get("Wireguard0").ok_or("Wireguard0")?)?;
    assert_eq!(
        tunnel.pointer("/public-key"),
        Some(&serde_json::json!(router_key))
    );
    assert_eq!(
        tunnel.pointer(&format!("/peers/{peer_key}/public-key")),
        Some(&serde_json::json!(peer_key)),
        "the peer is listed under its whole key: {tunnel}"
    );
    assert_eq!(
        tunnel.pointer(&format!("/peers/{peer_key}/comment")),
        Some(&serde_json::json!("peer-1")),
        "{tunnel}"
    );
    assert_eq!(
        tunnel.pointer(&format!("/peers/{peer_key}/preshared-key")),
        Some(&serde_json::json!("<redacted>"))
    );
    assert_eq!(
        tunnel.pointer("/listen-port"),
        Some(&serde_json::json!("51820"))
    );
    Ok(())
}
