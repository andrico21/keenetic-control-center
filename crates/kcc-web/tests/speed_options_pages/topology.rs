//! The speed limits on the pages of a real router's topology, and what a failed IPv6 subnet
//! addition says it left behind.
//!
//! The port rows of `show interface` are keyed by number and the bridge that carries kcc's
//! connection lists only VLAN interfaces, so nothing places a port: a segment limit is for a
//! bridge, one on the connection's bridge asks first and runs inside the recovery timer, and the
//! limit of every unregistered client is a management change to set.

use axum::http::StatusCode;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, migration, model::Profile, vlan_ports};

use crate::{
    support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::{form, text},
        web::Fixture,
    },
    tests::running,
};

/// The segment options pages of the router `home`.
const BASE: &str = "/ui/r/home/segments/options";

/// A fixture whose router has its ports behind VLANs, keyed by number, running as a router
/// with `faults` injected.
async fn vlan_fixture(faults: FaultInjection) -> TestResult<Fixture> {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some("router".to_owned());
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", vlan_ports::listing())
        .faults(faults)
        .reached_directly()
        .build()?
        .with_migration(scenario);
    Fixture::with_router(fake).await
}

/// Lesson 5: a segment limit on a port is refused, whichever way the port is named, and
/// nothing is sent.
#[tokio::test]
async fn a_segment_limit_on_a_port_is_refused_by_either_spelling() -> TestResult {
    let fixture = vlan_fixture(vlan_ports::faults()).await?;
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();

    for name in ["GigabitEthernet0/2", "2"] {
        let refused = fixture
            .post(
                &format!("{BASE}/speed"),
                &admin,
                &form(&[("name", name), ("rate", "1"), ("confirm", "yes")]),
            )
            .await?;
        assert_ne!(refused.status(), StatusCode::OK, "{name}");
        assert!(!refused.status().is_server_error(), "{name}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    assert_eq!(running(&fixture, "traffic-shape"), Vec::<String>::new());
    Ok(())
}

/// Lesson 5: the bridge that carries kcc's connection asks first and then runs inside the
/// recovery timer, though the topology lists no port in it.
#[tokio::test]
async fn the_bridge_of_a_vlan_only_topology_asks_first_and_runs_in_the_timer() -> TestResult {
    let fixture = vlan_fixture(vlan_ports::faults()).await?;
    let admin = fixture.login("admin").await?;
    let pairs = [("name", "Bridge0"), ("rate", "6000")];

    let confirm = asks_first(&fixture, &admin, (&format!("{BASE}/speed"), &pairs)).await?;
    assert!(confirm.contains("/speed"), "{confirm}");
    runs_in_timer(
        &fixture,
        &admin,
        (&format!("{BASE}/speed"), &pairs),
        "router",
    )
    .await?;

    assert_eq!(
        running(&fixture, "traffic-shape"),
        ["traffic-shape rate 6000"]
    );
    Ok(())
}

/// A limit left on a port is removed as a management change: it asks first, then runs inside
/// the timer. The page names the row by its id, so the key spelling of the port is 404 and sends
/// nothing.
#[tokio::test]
async fn a_limit_left_on_a_port_is_removed_in_the_timer() -> TestResult {
    let fixture = vlan_fixture(vlan_ports::faults()).await?;
    assert!(
        fixture
            .handle()
            .configure("interface GigabitEthernet0/5 traffic-shape rate 4000")
    );
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();
    let keyed = fixture
        .post(
            &format!("{BASE}/speed-remove?name=5"),
            &admin,
            &form(&[("confirm", "yes")]),
        )
        .await?;
    assert_eq!(keyed.status(), StatusCode::NOT_FOUND);
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    let path = format!("{BASE}/speed-remove?name=GigabitEthernet0%2F5");
    drop(asks_first(&fixture, &admin, (&path, &[])).await?);
    runs_in_timer(&fixture, &admin, (&path, &[]), "router").await?;

    assert_eq!(running(&fixture, "traffic-shape"), Vec::<String>::new());
    Ok(())
}

/// Owner question 1: setting the limit of every unregistered client asks first and runs in the
/// timer; removing it does neither.
#[tokio::test]
async fn the_unregistered_limit_asks_first_to_set_and_not_to_remove() -> TestResult {
    let fixture = vlan_fixture(vlan_ports::faults()).await?;
    let admin = fixture.login("admin").await?;
    let page = "/ui/r/home/clients/unregistered-limit";

    drop(asks_first(&fixture, &admin, (page, &[("rate", "2000")])).await?);
    runs_in_timer(&fixture, &admin, (page, &[("rate", "2000")]), "router").await?;
    assert_eq!(
        running(&fixture, "traffic-shape"),
        ["ip traffic-shape unknown-host rate 2000"]
    );

    let before = fixture.handle().request_log().len();
    let removed = fixture
        .post(
            "/ui/r/home/clients/unregistered-limit-remove",
            &admin,
            &form(&[]),
        )
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    let sent = commands_since(&fixture, before);
    assert!(
        sent.iter()
            .any(|line| line.starts_with("no ip traffic-shape")),
        "{sent:?}"
    );
    assert!(
        !sent.iter().any(|line| line.contains("fail-safe")),
        "the removal armed no timer: {sent:?}"
    );
    Ok(())
}

/// Lessons 1 and 7: a refused line of the subnet addition is undone and the page says what the
/// router holds now; the change is not audited as a success.
#[tokio::test]
async fn a_failed_subnet_addition_says_it_was_removed_again() -> TestResult {
    let faults = vlan_ports::faults().fail_parse_matching("ipv6 subnet Home mode", 1);
    let fixture = vlan_fixture(faults).await?;
    let admin = fixture.login("admin").await?;

    let answered = fixture
        .post(
            &format!("{BASE}/ipv6-subnet"),
            &admin,
            &form(&[
                ("name", "Home"),
                ("bind", "Bridge0"),
                ("mode", "slaac"),
                ("prefix_length", "64"),
                ("confirm", "yes"),
            ]),
        )
        .await?;

    let body = text(answered).await?;
    let said = tr_named(Locale::En, keys::DOMAINS_IPV6_SUBNET_REMOVED, "Home");
    assert!(body.contains(&said), "{said}: {body}");
    assert_eq!(running(&fixture, "ipv6"), Vec::<String>::new());
    assert_eq!(
        fixture.outcomes("web.segments_ipv6_subnet")?,
        ["rci_error"],
        "the attempt is audited as the router's refusal, never as a success"
    );
    Ok(())
}

/// Lesson 1: when the removal is refused too the page says to remove the subnet by hand.
#[tokio::test]
async fn a_subnet_that_cannot_be_removed_says_to_remove_it_by_hand() -> TestResult {
    let faults = vlan_ports::faults()
        .fail_parse_matching("ipv6 subnet Home bind", 1)
        .fail_parse_matching("no ipv6 subnet Home", 1);
    let fixture = vlan_fixture(faults).await?;
    let admin = fixture.login("admin").await?;

    let answered = fixture
        .post(
            &format!("{BASE}/ipv6-subnet"),
            &admin,
            &form(&[
                ("name", "Home"),
                ("bind", "Bridge0"),
                ("mode", "slaac"),
                ("confirm", "yes"),
            ]),
        )
        .await?;

    let body = text(answered).await?;
    let said = tr_named(Locale::En, keys::DOMAINS_IPV6_SUBNET_NOT_REMOVED, "Home");
    assert!(body.contains(&said), "{said}: {body}");
    Ok(())
}
