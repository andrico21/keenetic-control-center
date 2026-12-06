//! Wi-Fi networks, the `mws wlan` groups: read from the configuration, switched, given an
//! 802.11r mobility domain and key, added and removed, each line read back from the running
//! configuration.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::{fs, process};

use kcc_app::{
    audit::AUDIT_FILE_NAME,
    workflow::{PresencePredicate, VerificationSpec, WorkflowError},
};
use kcc_catalog::Risk;
use kcc_config::config_text::{flatten, parse};
use kcc_domain::{
    DomainError, interfaces,
    wifi::{
        self, MobilityDomain, NetworkSwitch,
        network_add::NetworkAddError,
        network_plan::{
            apply_network_add, plan_network_add, plan_network_ft_key, plan_network_mobility_domain,
            plan_network_remove, plan_network_switch,
        },
        network_spec::{NetworkEncryption, NetworkSpec},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FaultInjection, RequestRecord,
    leak::contains_secret,
    model::{Firmware, Model, Profile},
};
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, TraceCapture, refused_by_catalog};

/// The real-shape `show rc mws` fixture.
const CONFIGURATION: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-mws.json");

/// The id of the network `number`.
fn id(number: u8) -> TestResult<ObjectName> {
    Ok(ObjectName::try_from(format!("network-{number}"))?)
}

/// Whether the router's running configuration holds the line `words`.
fn holds(fixture: &Fixture, words: &str) -> TestResult<bool> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast).iter().any(|line| line.to_string() == words))
}

/// The CLI commands the router has been sent, as the parser received them.
fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// Gives the router two networks, the second bound to another segment, with an 802.11r key
/// and a password each; `key` and `password` are their run-time markers.
fn seed(fixture: &Fixture, key: &str, password: &str) {
    for (number, segment) in [(1_u8, "Bridge0"), (2, "Bridge1")] {
        for tail in [
            String::new(),
            format!(" ssid name ssid-{number}"),
            format!(" wpa psk {password}"),
            " encryption wpa2".to_owned(),
            format!(" bind {segment}"),
            " band all".to_owned(),
            " enable".to_owned(),
            " ft enable".to_owned(),
            format!(" ft iapp key {key}"),
        ] {
            let line = format!("mws wlan network-{number}{tail}");
            assert!(fixture.handle().configure(&line), "{line}");
        }
    }
}

/// A marker that no router or kcc text carries unless it was planted.
fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// Todo 44: the groups of the captured `show rc mws` read as networks.
///
/// Each shows its name, segment, bands and security as the router reports them, each switch it
/// names, the mobility domain, and whether a password and an 802.11r key are set; nothing is
/// read for a group that holds none of them.
#[tokio::test]
async fn networks_are_read_from_the_real_shape_groups() -> TestResult {
    let configuration: Value = serde_json::from_str(CONFIGURATION)?;
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?).rc_fixture(
        "/mws",
        configuration.get("mws").cloned().ok_or("a mws node")?,
    );
    let fixture = Fixture::spawn_builder(builder, None).await?;

    let networks = wifi::networks::read(fixture.context()).await?;
    fixture.shutdown().await?;

    let [first, second, third] = networks.as_slice() else {
        return Err("three networks".into());
    };
    assert_eq!(first.id, "network-1");
    assert_eq!(first.ssid.as_deref(), Some("ssid-1"));
    assert_eq!(first.segment.as_deref(), Some("Bridge0"));
    assert_eq!(first.encryption.as_deref(), Some("wpa2+3"));
    assert_eq!(first.bands, ["0", "1"]);
    assert_eq!(first.enabled, Some(true));
    assert_eq!(first.mobility_domain.as_deref(), Some("a1b2"));
    assert!(first.ft_key_set && first.password_set);
    assert_eq!(
        first.switches.iter().collect::<Vec<_>>(),
        [
            (&NetworkSwitch::BandSteering, &true),
            (&NetworkSwitch::FastTransition, &true),
            (&NetworkSwitch::ClientIsolation, &true),
            (&NetworkSwitch::RadioMeasurement, &true),
        ]
    );
    assert_eq!(second.switches.len(), 2);
    assert_eq!(third.id, "network-3");
    assert!(third.switches.is_empty() && !third.ft_key_set && third.enabled.is_none());
    assert!(third.password_set && third.bands.is_empty());
    Ok(())
}

/// Todo 44: a router without the node, or without the Wi-Fi system, has no networks.
#[tokio::test]
async fn a_router_that_keeps_no_group_has_no_networks() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let networks = wifi::networks::read(fixture.context()).await?;
        fixture.shutdown().await?;
        assert!(networks.is_empty(), "{firmware:?}");
    }
    Ok(())
}

/// Todo 44: a network read leaves neither the password nor the 802.11r key in its model,
/// its `Debug` text or its JSON, though the router answers both as the text it stores.
#[tokio::test]
async fn a_network_read_holds_neither_the_password_nor_the_key() -> TestResult {
    let (key, password) = (marker("key"), marker("password"));
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &key, &password);

    let networks = wifi::networks::read(fixture.context()).await?;
    let rc = fixture.context().client.show_rc(json!({"mws": {}})).await?;
    fixture.shutdown().await?;

    assert!(
        rc.configuration_tree().to_string().contains(&key),
        "the router answers the key as it stores it"
    );
    assert!(networks.iter().all(|network| network.ft_key_set));
    for text in [format!("{networks:?}"), serde_json::to_string(&networks)?] {
        assert!(!text.contains(&key) && !text.contains(&password), "{text}");
    }
    Ok(())
}

/// Todo 44: each switch of a network is sent as its own line under that network's id, read
/// back from the running configuration and turned off by the `no` form; the other network
/// keeps its lines.
#[tokio::test]
async fn a_network_switch_is_sent_read_back_and_turned_off_under_its_own_id() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        seed(&fixture, &marker("key"), &marker("password"));
        let mut changes = fixture.changes().await?;
        for switch in NetworkSwitch::ALL {
            let on = plan_network_switch(fixture.context(), &id(1)?, switch, true).await;
            if firmware == Firmware::V4_3 {
                assert!(refused_by_catalog(&on), "{switch:?}: {on:?}");
                continue;
            }
            let line = format!(
                "mws wlan network-1 {}",
                switch.path().trim_prefix("mws wlan ")
            );
            drop(
                changes
                    .apply_cli(wifi::change_request(&id(1)?, &on?)?)
                    .await?,
            );
            assert!(holds(&fixture, &line)?, "{switch:?}");
            let networks = wifi::networks::read(fixture.context()).await?;
            let state = |number: usize| {
                let network = networks.get(number)?;
                network.switches.get(&switch)
            };
            assert_eq!(state(0), Some(&true), "{switch:?}");
            let other_line = line.replace("network-1", "network-2");
            let before = holds(&fixture, &other_line)?;
            let off = plan_network_switch(fixture.context(), &id(1)?, switch, false).await?;
            drop(
                changes
                    .apply_cli(wifi::change_request(&id(1)?, &off)?)
                    .await?,
            );
            assert!(!holds(&fixture, &line)?, "{switch:?}");
            assert_eq!(holds(&fixture, &other_line)?, before, "{switch:?}");
        }
        assert!(
            sent(&fixture)
                .iter()
                .all(|line| !line.contains("network-2")),
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: a switch, a mobility domain or a key for a network the router does not list is
/// refused with nothing sent, because such a line would create the group.
#[tokio::test]
async fn a_line_for_an_unlisted_network_is_refused_and_creates_nothing() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let missing = id(9)?;
    let domain = MobilityDomain::parse("0a0b").ok_or("a mobility domain")?;
    let key = SecretString::from(marker("other"));
    let plans = [
        plan_network_switch(
            fixture.context(),
            &missing,
            NetworkSwitch::ProtectedSetup,
            true,
        )
        .await,
        plan_network_mobility_domain(fixture.context(), &missing, Some(&domain)).await,
        plan_network_ft_key(fixture.context(), &missing, Some(key)).await,
        plan_network_ft_key(fixture.context(), &missing, None).await,
        plan_network_remove(fixture.context(), &missing).await,
    ];
    for plan in plans {
        assert!(matches!(plan, Err(DomainError::ItemAbsent)), "{plan:?}");
    }
    assert_eq!(sent(&fixture), Vec::<String>::new());
    assert!(!fixture.handle().running_config_text().contains("network-9"));
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44: a mobility domain is four hexadecimal digits; it is sent as its line, read back,
/// and cleared by the `no` form.
#[tokio::test]
async fn the_mobility_domain_is_four_hexadecimal_digits_sent_read_back_and_cleared() -> TestResult {
    for text in ["", "a1b", "a1b2c", "g1b2", "a1 b", "a1b\n"] {
        assert!(MobilityDomain::parse(text).is_none(), "{text:?}");
    }
    let domain = MobilityDomain::parse("0A1b").ok_or("a mobility domain")?;
    assert_eq!(domain.as_str(), "0A1b");
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let mut changes = fixture.changes().await?;
    let set = plan_network_mobility_domain(fixture.context(), &id(2)?, Some(&domain)).await?;
    drop(
        changes
            .apply_cli(wifi::change_request(&id(2)?, &set)?)
            .await?,
    );
    assert!(holds(&fixture, "mws wlan network-2 ft mdid 0A1b")?);
    let networks = wifi::networks::read(fixture.context()).await?;
    assert_eq!(
        networks
            .get(1)
            .and_then(|network| network.mobility_domain.as_deref()),
        Some("0A1b")
    );
    assert_eq!(
        networks
            .first()
            .and_then(|network| network.mobility_domain.as_deref()),
        None
    );
    let clear = plan_network_mobility_domain(fixture.context(), &id(2)?, None).await?;
    drop(
        changes
            .apply_cli(wifi::change_request(&id(2)?, &clear)?)
            .await?,
    );
    assert!(!holds(&fixture, "mws wlan network-2 ft mdid 0A1b")?);
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44: the 802.11r key is sent to the router and reaches no kcc sink.
///
/// It is read back as stored and different from the one before. It is in neither the plan or
/// request text, the result, the audit entry, the log, the request log nor the network model;
/// clearing it leaves no line.
#[tokio::test]
async fn the_ft_key_reaches_the_router_and_no_kcc_sink() -> TestResult {
    let trace = TraceCapture::install();
    let (old, new, password) = (marker("old"), marker("new"), marker("password"));
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &old, &password);
    let plan = plan_network_ft_key(
        fixture.context(),
        &id(1)?,
        Some(SecretString::from(new.clone())),
    )
    .await?;
    assert!(!contains_secret(&format!("{plan:?}"), &new));
    assert!(!contains_secret(
        &serde_json::to_string(&plan.requests)?,
        &new
    ));
    let request = wifi::change_request(&id(1)?, &plan)?;
    assert!(!contains_secret(&format!("{request:?}"), &new));
    assert!(!contains_secret(&serde_json::to_string(&request)?, &new));
    let mut changes = fixture.changes().await?;

    let result = changes.apply_cli(request).await?;
    let networks = wifi::networks::read(fixture.context()).await?;

    assert!(holds(
        &fixture,
        &format!("mws wlan network-1 ft iapp key {new}")
    )?);
    assert!(!holds(
        &fixture,
        &format!("mws wlan network-1 ft iapp key {old}")
    )?);
    assert!(networks.first().is_some_and(|network| network.ft_key_set));
    for text in [
        format!("{result:?}"),
        serde_json::to_string(&result)?,
        format!("{networks:?}"),
        format!("{:?}", fixture.handle().request_log()),
        String::from_utf8(fs::read(fixture.state_dir().join(AUDIT_FILE_NAME))?)?,
        trace.text().map_err(|error| error.to_string())?,
    ] {
        assert!(!contains_secret(&text, &new), "the new key reached a sink");
        assert!(!contains_secret(&text, &old), "the old key reached a sink");
    }
    let clear = plan_network_ft_key(fixture.context(), &id(1)?, None).await?;
    drop(
        changes
            .apply_cli(wifi::change_request(&id(1)?, &clear)?)
            .await?,
    );
    assert!(!holds(
        &fixture,
        &format!("mws wlan network-1 ft iapp key {new}")
    )?);
    let cleared = wifi::networks::read(fixture.context()).await?;
    assert!(cleared.first().is_some_and(|network| !network.ft_key_set));
    assert!(cleared.get(1).is_some_and(|network| network.ft_key_set));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44: a key the router cannot take as one CLI word is refused before anything is sent.
#[tokio::test]
async fn an_ft_key_with_a_control_character_is_refused_before_it_is_sent() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let planted = format!("{}\nnext", marker("bad"));
    let refused = plan_network_ft_key(
        fixture.context(),
        &id(1)?,
        Some(SecretString::from(planted.clone())),
    )
    .await;
    let error = refused.err().ok_or("a control character was accepted")?;
    assert!(!contains_secret(&format!("{error:?}"), &planted));
    assert_eq!(sent(&fixture).len(), 0);
    fixture.shutdown().await?;
    Ok(())
}

/// The spec of a new network.
fn spec(number: u8, password: &str) -> TestResult<NetworkSpec> {
    Ok(NetworkSpec::new(
        id(number)?,
        format!("ssid-{number}"),
        SecretString::from(password.to_owned()),
        ObjectName::try_from("Bridge0".to_owned())?,
        NetworkEncryption::Wpa3,
    ))
}

/// Todo 44: a new network is sent as its lines and its password stays secret.
///
/// The lines are its group, name, password, security, segment, bands and enabling, each read
/// back; the password reaches no kcc sink; an id the router lists is refused with nothing sent.
#[tokio::test]
async fn a_network_is_added_with_every_line_and_its_password_stays_secret() -> TestResult {
    let trace = TraceCapture::install();
    let password = marker("new-password");
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let planned = plan_network_add(fixture.context(), &spec(5, &password)?).await;
        if firmware == Firmware::V4_3 {
            assert!(refused_by_catalog(&planned), "{planned:?}");
            fixture.shutdown().await?;
            continue;
        }
        let plan = planned?;
        assert!(!contains_secret(&format!("{plan:?}"), &password));
        let mut changes = fixture.changes().await?;

        let result =
            apply_network_add(&mut changes, fixture.context(), &spec(5, &password)?).await?;
        let networks = wifi::networks::read(fixture.context()).await?;

        let [added] = networks.as_slice() else {
            return Err("one network".into());
        };
        assert_eq!(added.id, "network-5");
        assert_eq!(added.ssid.as_deref(), Some("ssid-5"));
        assert_eq!(added.segment.as_deref(), Some("Bridge0"));
        assert_eq!(added.encryption.as_deref(), Some("wpa3"));
        assert_eq!(added.bands, ["all"]);
        assert_eq!(added.enabled, Some(true));
        assert!(added.password_set);
        for text in [
            format!("{result:?}"),
            format!("{networks:?}"),
            format!("{:?}", fixture.handle().request_log()),
            fixture.handle().running_config_text(),
            String::from_utf8(fs::read(fixture.state_dir().join(AUDIT_FILE_NAME))?)?,
            trace.text().map_err(|error| error.to_string())?,
        ] {
            assert!(!contains_secret(&text, &password), "{text}");
        }
        let lines = sent(&fixture);
        assert_eq!(lines.len(), 7, "{lines:?}");
        let before = lines.len();
        let again = plan_network_add(fixture.context(), &spec(5, &password)?).await;
        assert!(refused_by_catalog(&again), "{again:?}");
        assert_eq!(sent(&fixture).len(), before);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: removing a network takes its group and nothing of its neighbour, and the
/// configuration read-back shows the group gone; the router's removal of a group it does not
/// list is a typed refusal.
#[tokio::test]
async fn removing_a_network_takes_only_its_group() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let mut changes = fixture.changes().await?;

    let plan = plan_network_remove(fixture.context(), &id(1)?).await?;
    drop(
        changes
            .apply_cli(wifi::change_request(&id(1)?, &plan)?)
            .await?,
    );
    let networks = wifi::networks::read(fixture.context()).await?;

    assert!(!holds(&fixture, "mws wlan network-1")?);
    let [kept] = networks.as_slice() else {
        return Err("one network left".into());
    };
    assert_eq!(kept.id, "network-2");
    assert!(kept.ft_key_set && kept.password_set && kept.enabled == Some(true));
    let again = plan_network_remove(fixture.context(), &id(1)?).await;
    assert!(matches!(again, Err(DomainError::ItemAbsent)), "{again:?}");
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44: removing a network takes the management verdict of its segment.
///
/// It is a management change, with the recovery bracket, as far as the segment it is bound to
/// may carry kcc's own connection; a network bound to none the router reports fails closed.
#[tokio::test]
async fn removing_a_network_takes_the_management_verdict_of_its_segment() -> TestResult {
    for fixture in [
        Fixture::spawn(Firmware::V5_1).await?,
        Fixture::spawn_unreached(Firmware::V5_1).await?,
    ] {
        seed(&fixture, &marker("key"), &marker("password"));
        assert!(fixture.handle().configure("mws wlan network-3"));
        for (number, segment) in [(1_u8, "Bridge0"), (2, "Bridge1")] {
            let verdict = interfaces::detect_management(
                fixture.context(),
                &ObjectName::try_from(segment.to_owned())?,
            )
            .await?;
            let plan = plan_network_remove(fixture.context(), &id(number)?).await?;
            assert_eq!(plan.risk, verdict.risk(), "network-{number} on {segment}");
        }
        let unbound = plan_network_remove(fixture.context(), &id(3)?).await?;
        assert_eq!(unbound.risk, Risk::Management);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: a router that ignores the lines of a network is not reported as applied.
///
/// A switch, a new password, an added network and a removed one each fail their read-back of
/// the running configuration when the router acknowledges the lines and keeps nothing.
#[tokio::test]
async fn a_router_that_ignores_the_lines_of_a_network_is_not_reported_as_applied() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let mut changes = fixture.changes().await?;
    let switch = plan_network_switch(
        fixture.context(),
        &id(1)?,
        NetworkSwitch::RadioMeasurement,
        true,
    )
    .await?;
    let key = plan_network_ft_key(
        fixture.context(),
        &id(1)?,
        Some(SecretString::from(marker("new-key"))),
    )
    .await?;
    let removed = plan_network_remove(fixture.context(), &id(2)?).await?;
    for (name, plan) in [(id(1)?, switch), (id(1)?, key), (id(2)?, removed)] {
        let ignored = changes.apply_cli(wifi::change_request(&name, &plan)?).await;
        assert!(
            matches!(ignored, Err(WorkflowError::VerificationFailed { field: _ })),
            "{name}: {ignored:?}"
        );
    }
    let added = apply_network_add(
        &mut changes,
        fixture.context(),
        &spec(5, &marker("new-password"))?,
    )
    .await;
    assert!(
        matches!(
            &added,
            Err(NetworkAddError::NotCreated { source })
                if matches!(**source, WorkflowError::VerificationFailed { field: _ })
        ),
        "{added:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// The predicate and the expected words or prefix of each read-back of `request`.
fn read_backs(specs: &[VerificationSpec]) -> Vec<(Option<PresencePredicate>, Value)> {
    specs
        .iter()
        .map(|spec| (spec.predicate, spec.expected.clone()))
        .collect()
}

/// Todo 44: each plan reads back its own row.
///
/// That is the exact line under the exact network id: present for a switch turned on and a
/// mobility domain set, absent for a switch turned off and a removed network, the stored key
/// changed for a key, and the password changed for an added network.
#[tokio::test]
async fn each_network_plan_carries_the_read_back_of_its_own_row() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &marker("key"), &marker("password"));
    let router = fixture.context();
    let words = |tail: &[&str]| json!(["mws", "wlan"].iter().chain(tail).collect::<Vec<_>>());
    let on = plan_network_switch(router, &id(1)?, NetworkSwitch::RadioMeasurement, true).await?;
    let off = plan_network_switch(router, &id(1)?, NetworkSwitch::ClientIsolation, false).await?;
    let mdid =
        plan_network_mobility_domain(router, &id(2)?, MobilityDomain::parse("0a0b").as_ref())
            .await?;
    let removed = plan_network_remove(router, &id(2)?).await?;
    for (name, plan, expected) in [
        (
            id(1)?,
            on,
            vec![(
                Some(PresencePredicate::ConfigCommand),
                words(&["network-1", "rrm", "enable"]),
            )],
        ),
        (
            id(1)?,
            off,
            vec![(
                Some(PresencePredicate::ConfigCommandAbsent),
                words(&["network-1", "peer-isolation"]),
            )],
        ),
        (
            id(2)?,
            mdid,
            vec![(
                Some(PresencePredicate::ConfigCommand),
                words(&["network-2", "ft", "mdid", "0a0b"]),
            )],
        ),
        (
            id(2)?,
            removed,
            vec![(
                Some(PresencePredicate::ConfigCommandAbsent),
                words(&["network-2"]),
            )],
        ),
    ] {
        let request = wifi::change_request(&name, &plan)?;
        assert_eq!(read_backs(&request.verify), expected, "{name}");
    }
    let planted = marker("new-key");
    let key =
        plan_network_ft_key(router, &id(1)?, Some(SecretString::from(planted.clone()))).await?;
    let key_request = wifi::change_request(&id(1)?, &key)?;
    assert_eq!(
        read_backs(&key_request.verify),
        [(
            Some(PresencePredicate::ConfigSecretReplaced),
            json!("mws wlan network-1 ft iapp key")
        )]
    );
    let added = plan_network_add(router, &spec(5, &marker("new-password"))?).await?;
    let request = wifi::change_request(&id(5)?, &added)?;
    let found = read_backs(&request.verify);
    assert_eq!(found.len(), 7, "{found:?}");
    for tail in [
        vec!["network-5"],
        vec!["network-5", "ssid", "name", "ssid-5"],
        vec!["network-5", "encryption", "wpa3"],
        vec!["network-5", "bind", "Bridge0"],
        vec!["network-5", "band", "all"],
        vec!["network-5", "enable"],
    ] {
        assert!(
            found.contains(&(Some(PresencePredicate::ConfigCommand), words(&tail))),
            "{tail:?}: {found:?}"
        );
    }
    assert!(found.contains(&(
        Some(PresencePredicate::ConfigSecretReplaced),
        json!("mws wlan network-5 wpa psk")
    )));
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44: a network is bound only to a bridge the router lists: another segment is refused
/// with nothing sent, so a line never binds a new network to an interface that is not there.
#[tokio::test]
async fn a_network_bound_to_a_segment_the_router_lacks_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for segment in ["Bridge9", "WifiMaster0", "GigabitEthernet0/1"] {
        let wrong = NetworkSpec::new(
            id(6)?,
            "ssid-6".to_owned(),
            SecretString::from(marker("password")),
            ObjectName::try_from(segment.to_owned())?,
            NetworkEncryption::Wpa2,
        );
        let refused = plan_network_add(fixture.context(), &wrong).await;
        assert!(refused_by_catalog(&refused), "{segment}: {refused:?}");
    }
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}
