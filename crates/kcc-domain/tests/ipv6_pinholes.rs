//! IPv6 pinholes (`ipv6 static`): added and removed one line at a time, read back by their whole
//! identity, and refused before anything is sent when they are listed already, unlisted or
//! extended by another listed pinhole.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::CliCommand;
use kcc_domain::{
    DomainError,
    nat::pinhole::{
        change,
        model::{Pinhole, Protocol},
        read,
    },
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
    vlan_ports,
};

use crate::support::{Fixture, PROFILES, TestResult};

/// The first host's MAC address.
const HOST_ONE: &str = "02:00:00:00:00:01";
/// The second host's MAC address.
const HOST_TWO: &str = "02:00:00:00:00:02";

/// A TCP pinhole to `mac` on the interface `ISP` for the port `port`.
fn web(mac: &str, port: u16) -> TestResult<Pinhole> {
    Ok(Pinhole::new(mac)?
        .with_protocol(Protocol::Tcp)
        .on_interface("ISP")
        .with_ports(port, None)?)
}

/// The words of every pinhole row the router lists.
async fn listed(fixture: &Fixture) -> TestResult<Vec<String>> {
    Ok(read::rows(fixture.context())
        .await?
        .iter()
        .map(|row| row.words.join(" "))
        .collect())
}

/// A pinhole is added, listed as the row it is, and read back, on every firmware line.
#[tokio::test]
async fn an_added_pinhole_is_listed_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let planned = change::plan_add(fixture.context(), &web(HOST_ONE, 443)?).await?;
        let mut changes = fixture.changes().await?;

        drop(change::apply(&mut changes, &planned).await?);

        assert_eq!(
            listed(&fixture).await?,
            [format!("tcp ISP {HOST_ONE} 443")],
            "{firmware}"
        );
        assert_eq!(
            fixture.commands_sent().last().map(String::as_str),
            Some(format!("ipv6 static tcp ISP {HOST_ONE} 443").as_str()),
            "{firmware}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges the line and keeps the old state fails the read-back.
#[tokio::test]
async fn an_acknowledged_addition_that_changed_nothing_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let planned = change::plan_add(fixture.context(), &web(HOST_ONE, 443)?).await?;
        let mut changes = fixture.changes().await?;

        let outcome = change::apply(&mut changes, &planned).await;

        assert!(outcome.is_err(), "{firmware}: an ignored addition passed");
        assert!(listed(&fixture).await?.is_empty(), "{firmware}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The addition reads back the pinhole beside its own: dropping it fails the read-back.
#[tokio::test]
async fn an_addition_reads_back_the_pinholes_beside_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("ipv6 static tcp ISP {HOST_TWO} 22"))
        );
        let planned = change::plan_add(fixture.context(), &web(HOST_ONE, 80)?).await?;
        let kept = planned.verify.iter().any(|spec| {
            spec.expected
                .as_array()
                .is_some_and(|words| words.last().and_then(|word| word.as_str()) == Some("22"))
        });
        assert!(
            kept,
            "{firmware}: the neighbour is not read back as staying"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A pinhole that is listed is not added twice, an interface is named as the router lists it,
/// and a malformed value is refused: nothing is sent.
#[tokio::test]
async fn an_addition_that_cannot_be_right_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("ipv6 static tcp ISP {HOST_ONE} 443"))
    );
    let before = fixture.commands_sent().len();

    let again = change::plan_add(fixture.context(), &web(HOST_ONE, 443)?).await;
    let case = change::plan_add(
        fixture.context(),
        &Pinhole::new(HOST_ONE)?.on_interface("isp"),
    )
    .await;

    assert!(matches!(again, Err(DomainError::ItemExists)));
    assert!(matches!(case, Err(DomainError::ItemAbsent)));
    for text in [
        "",
        "02:00:00:00:00",
        "gg:00:00:00:00:01",
        "02:00:00:00:00:01 reboot",
        "02:00:00:00:00:01;x",
    ] {
        assert!(
            matches!(
                Pinhole::new(text),
                Err(DomainError::Validation { issues: _ })
            ),
            "{text:?}"
        );
    }
    assert!(
        Pinhole::new(HOST_ONE)?.with_ports(80, None).is_err(),
        "a port with no protocol"
    );
    assert!(
        Pinhole::new(HOST_ONE)?
            .with_protocol(Protocol::Icmp6)
            .with_ports(80, None)
            .is_err(),
        "a port on ICMPv6"
    );
    assert!(
        Pinhole::new(HOST_ONE)?
            .with_protocol(Protocol::Udp)
            .with_ports(90, Some(80))
            .is_err(),
        "a reversed range"
    );
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// One of two pinholes goes, the other stays, and the sole pinhole of the table goes too.
#[tokio::test]
async fn a_removal_takes_the_named_pinhole_and_only_that() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            format!("ipv6 static tcp ISP {HOST_ONE} 443"),
            format!("ipv6 static udp ISP {HOST_TWO} 53"),
        ] {
            assert!(fixture.handle().configure(&line));
        }
        let mut changes = fixture.changes().await?;

        let first = change::plan_remove(fixture.context(), &web(HOST_ONE, 443)?).await?;
        drop(change::apply(&mut changes, &first).await?);
        assert_eq!(
            listed(&fixture).await?,
            [format!("udp ISP {HOST_TWO} 53")],
            "{firmware}"
        );

        let sole = Pinhole::new(HOST_TWO)?
            .with_protocol(Protocol::Udp)
            .on_interface("ISP")
            .with_ports(53, None)?;
        let last = change::plan_remove(fixture.context(), &sole).await?;
        drop(change::apply(&mut changes, &last).await?);
        assert!(listed(&fixture).await?.is_empty(), "{firmware}");
        assert_eq!(
            fixture.commands_sent().last().map(String::as_str),
            Some(format!("no ipv6 static udp ISP {HOST_TWO} 53").as_str()),
            "{firmware}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A removal the router acknowledges and does not carry out fails the read-back.
#[tokio::test]
async fn an_acknowledged_removal_that_changed_nothing_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        PROFILES[1],
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("ipv6 static tcp ISP {HOST_ONE} 443"))
    );
    let planned = change::plan_remove(fixture.context(), &web(HOST_ONE, 443)?).await?;
    let mut changes = fixture.changes().await?;

    let outcome = change::apply(&mut changes, &planned).await;

    assert!(outcome.is_err(), "an ignored removal passed");
    assert_eq!(listed(&fixture).await?.len(), 1);
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A pinhole the router does not list, and one another pinhole extends (the router may take
/// both), are refused and nothing is sent.
#[tokio::test]
async fn a_removal_that_names_no_single_pinhole_is_refused() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in [
        format!("ipv6 static tcp ISP {HOST_ONE} 80"),
        format!("ipv6 static tcp ISP {HOST_ONE} 80 through 90"),
    ] {
        assert!(fixture.handle().configure(&line));
    }
    let before = fixture.commands_sent().len();

    let absent = change::plan_remove(fixture.context(), &web(HOST_TWO, 80)?).await;
    let extended = change::plan_remove(fixture.context(), &web(HOST_ONE, 80)?).await;
    let case = change::plan_remove(
        fixture.context(),
        &Pinhole::new(HOST_ONE)?
            .with_protocol(Protocol::Tcp)
            .on_interface("isp"),
    )
    .await;

    assert!(matches!(absent, Err(DomainError::ItemAbsent)));
    assert!(matches!(extended, Err(DomainError::ItemAmbiguous)));
    assert!(matches!(case, Err(DomainError::ItemAbsent)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// A property line sets the row at its position, and a line the crate does not model keeps its
/// words and has no pinhole.
#[tokio::test]
async fn rows_carry_their_properties_and_keep_lines_they_do_not_model() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in [
        format!("ipv6 static tcp ISP {HOST_ONE} 443"),
        format!("ipv6 static {HOST_TWO}"),
        "ipv6 static icmp6 stray words here".to_owned(),
        "ipv6 static rule 1 disable".to_owned(),
        "ipv6 static rule 0 schedule night".to_owned(),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }

    let rows = read::rows(fixture.context()).await?;

    let [first, second, odd] = rows.as_slice() else {
        return Err(format!("three rows, got {}", rows.len()).into());
    };
    assert_eq!(
        (first.disabled, first.schedule.as_deref()),
        (false, Some("night"))
    );
    assert_eq!((second.disabled, second.schedule.as_deref()), (true, None));
    assert!(first.pinhole.is_some() && second.pinhole.is_some());
    assert!(odd.pinhole.is_none(), "an unmodelled row has no pinhole");
    fixture.shutdown().await?;
    Ok(())
}

/// A line the router refuses is a failure and leaves no pinhole behind.
#[tokio::test]
async fn a_line_the_router_refuses_leaves_nothing_behind() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        PROFILES[1],
        FaultInjection::default().fail_parse_matching("ipv6 static", 1),
    )
    .await?;
    let planned = change::plan_add(fixture.context(), &web(HOST_ONE, 443)?).await?;
    let mut changes = fixture.changes().await?;

    let refused = change::apply(&mut changes, &planned).await;

    assert!(refused.is_err(), "a refused line was reported applied");
    assert_eq!(listed(&fixture).await?, Vec::<String>::new());
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that drops a pinhole beside the added one while it applies the change fails the
/// read-back of that neighbour.
#[tokio::test]
async fn a_neighbour_that_is_gone_after_an_addition_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("ipv6 static tcp ISP {HOST_TWO} 22"))
    );
    let planned = change::plan_add(fixture.context(), &web(HOST_ONE, 80)?).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("no ipv6 static tcp ISP {HOST_TWO} 22"))
    );
    let mut changes = fixture.changes().await?;

    let outcome = change::apply(&mut changes, &planned).await;

    assert!(outcome.is_err(), "the lost neighbour went unnoticed");
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// The protocol of a pinhole is read in any letter case.
#[test]
fn a_protocol_is_read_in_any_case() {
    assert_eq!(Protocol::named("TCPUDP"), Some(Protocol::TcpUdp));
    assert_eq!(Protocol::named("Icmp6"), Some(Protocol::Icmp6));
}

/// A pinhole that a longer listed row begins with (all ports over one port, one port over a
/// range) cannot be told from that row by a read-back: the addition is refused and nothing is
/// sent.
#[tokio::test]
async fn a_pinhole_that_a_listed_row_extends_is_not_added() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in [
        format!("ipv6 static tcp {HOST_ONE} 443"),
        format!("ipv6 static udp {HOST_TWO} 80 through 90"),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    let before = fixture.commands_sent().len();

    let all_ports = change::plan_add(
        fixture.context(),
        &Pinhole::new(HOST_ONE)?.with_protocol(Protocol::Tcp),
    )
    .await;
    let one_port = change::plan_add(
        fixture.context(),
        &Pinhole::new(HOST_TWO)?
            .with_protocol(Protocol::Udp)
            .with_ports(80, None)?,
    )
    .await;

    assert!(matches!(all_ports, Err(DomainError::ItemAmbiguous)));
    assert!(matches!(one_port, Err(DomainError::ItemAmbiguous)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// An interface typed as its row key is sent as the row's own id, for an addition and a
/// removal, on a router that keys its ports by number.
#[tokio::test]
async fn an_interface_typed_as_its_row_key_is_sent_as_the_rows_id() -> TestResult {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let typed = Pinhole::new(HOST_ONE)?
        .with_protocol(Protocol::Tcp)
        .on_interface("2")
        .with_ports(443, None)?;

    let added = change::plan_add(fixture.context(), &typed).await?;
    assert!(fixture.handle().configure(&format!(
        "ipv6 static tcp GigabitEthernet0/2 {HOST_ONE} 443"
    )));
    let removed = change::plan_remove(fixture.context(), &typed).await?;

    for planned in [&added, &removed] {
        let sent = planned
            .commands
            .first()
            .map(CliCommand::expose_for_send)
            .transpose()?
            .map(|line| line.as_str().to_owned());
        assert!(
            sent.is_some_and(|line| line.contains(" GigabitEthernet0/2 ")),
            "the key spelling reached the router"
        );
    }
    fixture.shutdown().await?;
    Ok(())
}
