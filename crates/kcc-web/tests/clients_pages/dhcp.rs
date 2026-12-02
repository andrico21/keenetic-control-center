//! The DHCP page: per-role views and controls, a pool and a static lease applied and read
//! back, a static lease outside every pool refused with its field error, and a router
//! refusal.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, log_capture, model::Profile};

use crate::{
    row,
    support::{
        outcome::TestResult,
        page::{form, header_text, said, text},
        web::Fixture,
    },
};

/// The pools view.
const PAGE: &str = "/ui/r/home/dhcp";

/// A valid pool on the fixture's home network.
pub(crate) const POOL: [(&str, &str); 8] = [
    ("name", "Pool23"),
    ("begin", "192.0.2.80"),
    ("end", "192.0.2.120"),
    ("gateway", "192.0.2.1"),
    ("dns", "192.0.2.1"),
    ("lease", "3600"),
    ("interface", "Bridge0"),
    ("enabled", "on"),
];

#[tokio::test]
async fn each_role_sees_the_views_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let pools = text(fixture.get(PAGE, &browser).await?).await?;
        for shown in [
            said(Locale::En, keys::WEB_DHCP_TITLE),
            said(Locale::En, keys::WEB_KIT_TABLE_EMPTY),
            "href=\"/ui/r/home/dhcp/bindings\"".to_owned(),
            "href=\"/ui/r/home/dhcp\" aria-current=\"page\"".to_owned(),
        ] {
            assert!(pools.contains(&shown), "{account} misses {shown}");
        }
        assert_eq!(
            pools.contains("hx-get=\"/ui/r/home/dhcp/pools/edit\""),
            changes,
            "{account} add pool"
        );
        let bindings = text(fixture.get(&format!("{PAGE}/bindings"), &browser).await?).await?;
        let bound = row(&bindings, "02:00:00:00:10:03").ok_or("binding row")?;
        for shown in ["phone-registered", "192.0.2.23", "1\u{a0}h"] {
            assert!(bound.contains(shown), "{account} misses {shown} in {bound}");
        }
        assert_eq!(
            bound.contains("hx-get=\"/ui/r/home/dhcp/leases/new?mac=02%3A00%3A00%3A00%3A10%3A03&#38;address=192.0.2.23\""),
            changes,
            "{account} make static"
        );
    }
    let viewer = fixture.login("viewer").await?;
    let arp = text(fixture.get(&format!("{PAGE}/arp"), &viewer).await?).await?;
    assert!(arp.contains("REACHABLE"), "ARP states: {arp}");
    let unknown = fixture.get(&format!("{PAGE}/routes"), &viewer).await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND, "unknown view");
    let refused = fixture
        .post(&format!("{PAGE}/pools/edit"), &viewer, &form(&POOL))
        .await?;
    assert_eq!(
        refused.status(),
        StatusCode::FORBIDDEN,
        "the route checks too"
    );
    let dialog = fixture.get(&format!("{PAGE}/leases/new"), &viewer).await?;
    assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "no dialog either");
    Ok(())
}

#[tokio::test]
async fn a_pool_and_a_static_lease_are_applied_and_read_back() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let created = fixture
        .post(&format!("{PAGE}/pools/edit"), &operator, &form(&POOL))
        .await?;
    assert_eq!(created.status(), StatusCode::OK, "pool applied");
    let body = text(created).await?;
    for expected in [
        said(Locale::En, keys::WEB_KIT_DONE_UNSAVED),
        "id=\"dhcp-region\" hx-swap-oob=\"true\"".to_owned(),
        "192.0.2.80 to 192.0.2.120".to_owned(),
    ] {
        assert!(body.contains(&expected), "missing {expected} in {body}");
    }
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ip dhcp pool Pool23"),
        "the router has the pool"
    );
    let editor = text(
        fixture
            .get(&format!("{PAGE}/pools/edit?name=Pool23"), &operator)
            .await?,
    )
    .await?;
    assert!(
        editor.contains("name=\"existing\" value=\"1\"") && editor.contains("value=\"3600\""),
        "the editor starts from the pool: {editor}"
    );
    let lease = form(&[("mac", "02:00:00:00:10:aa"), ("address", "192.0.2.99")]);
    let added = fixture
        .post(&format!("{PAGE}/leases/new"), &operator, &lease)
        .await?;
    assert_eq!(added.status(), StatusCode::OK, "lease applied");
    let read_back = text(added).await?;
    let reserved = row(&read_back, "02:00:00:00:10:aa").ok_or("lease read back")?;
    assert!(reserved.contains("192.0.2.99"), "the address: {reserved}");
    assert!(
        fixture
            .audit()?
            .iter()
            .any(|entry| entry.action == "web.dhcp_static_lease" && entry.outcome == "success"),
        "audited"
    );
    Ok(())
}

/// Todo 34: the DHCP page adds a static lease on a pool bound by the interface's name.
///
/// `show interface` of the real shape names `Bridge1` `net-2` and the pool binds that name,
/// as 2 of the 4 pools of a real KN-1811 on 5.1.10 do; the lease is applied and read back.
#[tokio::test]
async fn a_static_lease_is_added_on_a_pool_bound_by_the_interface_name() -> TestResult {
    let interfaces: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json"
    ))?;
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture("interface", interfaces)
            .reached_directly()
            .build()?,
    )
    .await?;
    let operator = fixture.login("operator").await?;
    let pool = form(&[
        ("name", "Pool27"),
        ("begin", "198.51.100.10"),
        ("end", "198.51.100.50"),
        ("gateway", "198.51.100.24"),
        ("dns", "198.51.100.24"),
        ("lease", "3600"),
        ("interface", "net-2"),
        ("enabled", "on"),
    ]);
    let created = fixture
        .post(&format!("{PAGE}/pools/edit"), &operator, &pool)
        .await?;
    assert_eq!(created.status(), StatusCode::OK, "pool applied");

    let lease = form(&[("mac", "02:00:00:00:34:aa"), ("address", "198.51.100.77")]);
    let added = fixture
        .post(&format!("{PAGE}/leases/new"), &operator, &lease)
        .await?;

    assert_eq!(added.status(), StatusCode::OK, "lease applied");
    let read_back = text(added).await?;
    let reserved = row(&read_back, "02:00:00:00:34:aa").ok_or("lease read back")?;
    assert!(
        reserved.contains("198.51.100.77"),
        "the address: {reserved}"
    );
    Ok(())
}

#[tokio::test]
async fn a_static_lease_outside_every_pool_shows_the_field_error() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    drop(fixture.get(PAGE, &operator).await?);
    let before = fixture.handle().request_count();
    let typo = form(&[("mac", "02:00:00:00:10"), ("address", "192.0.2.99")]);
    let refused = fixture
        .post(&format!("{PAGE}/leases/new"), &operator, &typo)
        .await?;
    assert_eq!(
        refused.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "MAC error"
    );
    assert!(
        text(refused)
            .await?
            .contains(&said(Locale::En, keys::WEB_DHCP_ERROR_MAC)),
        "the MAC rule"
    );
    assert_eq!(fixture.handle().request_count(), before, "nothing sent");
    let running = fixture.handle().running_config_text();
    let outside = form(&[("mac", "02:00:00:00:10:aa"), ("address", "198.51.100.25")]);
    let response = fixture
        .post(&format!("{PAGE}/leases/new"), &operator, &outside)
        .await?;
    assert_eq!(
        response.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "field error"
    );
    assert_eq!(
        header_text(&response, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "back into the dialog"
    );
    let body = text(response).await?;
    assert!(
        body.contains(&said(Locale::En, keys::WEB_DHCP_ERROR_OUTSIDE)),
        "the pool rule: {body}"
    );
    assert!(
        body.contains("value=\"198.51.100.25\""),
        "the value as typed"
    );
    assert_eq!(
        fixture.handle().running_config_text(),
        running,
        "no lease written"
    );
    assert!(
        fixture
            .audit()?
            .iter()
            .any(|entry| entry.action == "web.dhcp_static_lease"
                && entry.outcome == "validation_failed"),
        "audited"
    );
    Ok(())
}

/// W3-04: the pool editor clears DNS and never overwrites a pool.
///
/// An emptied DNS field removes the pool's DNS server, two DNS servers are a field error
/// instead of a silent drop, a new pool cannot take the name of an existing one, and
/// editing the existing pool still applies.
#[tokio::test]
async fn the_pool_editor_clears_dns_and_never_overwrites_a_pool() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/pools/edit");
    let created = fixture.post(&path, &operator, &form(&POOL)).await?;
    assert_eq!(created.status(), StatusCode::OK, "pool applied");
    let cleared = fixture
        .post(&path, &operator, &pool_with(("dns", ""), true))
        .await?;

    assert_eq!(cleared.status(), StatusCode::OK, "the edit applies");
    let running = fixture.handle().running_config_text();
    assert!(running.contains("ip dhcp pool Pool23"), "{running}");
    assert!(!running.contains("dns-server"), "DNS cleared: {running}");

    let two = fixture
        .post(
            &path,
            &operator,
            &pool_with(("dns", "192.0.2.1, 192.0.2.2"), true),
        )
        .await?;
    assert_eq!(two.status(), StatusCode::UNPROCESSABLE_ENTITY, "two DNS");
    assert!(
        text(two)
            .await?
            .contains(&said(Locale::En, keys::WEB_DHCP_ERROR_DNS_ONE)),
        "the DNS rule"
    );
    assert_eq!(
        fixture.handle().running_config_text(),
        running,
        "nothing sent"
    );

    let refused = fixture
        .post(&path, &operator, &pool_with(("begin", "192.0.2.81"), false))
        .await?;
    assert_eq!(
        refused.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "name taken"
    );
    assert!(
        text(refused)
            .await?
            .contains(&said(Locale::En, keys::WEB_DHCP_ERROR_NAME_TAKEN)),
        "the name rule"
    );
    assert_eq!(
        fixture.handle().running_config_text(),
        running,
        "not overwritten"
    );
    Ok(())
}

/// The `POOL` form with `field` changed, sent as an edit of the existing pool or as a new
/// one.
fn pool_with(field: (&str, &'static str), existing: bool) -> String {
    let mut fields = POOL
        .map(|(name, value)| (name, if name == field.0 { field.1 } else { value }))
        .to_vec();
    if existing {
        fields.push(("existing", "1"));
    }
    form(&fields)
}

/// Todo 9: a broken client list logs one WARN however often the page is read, and the
/// page still shows the leases, named by the leases themselves (todo 13).
#[tokio::test]
async fn a_broken_client_list_is_logged_and_the_leases_still_render() -> TestResult {
    let (captured, _guard) = log_capture::start();
    let faults = FaultInjection::default().fail_read_matching("show/ip/hotspot", 100);
    let fixture = Fixture::with_faults(faults).await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture.get(&format!("{PAGE}/bindings"), &viewer).await?;

    assert_eq!(response.status(), StatusCode::OK);
    let bindings = text(response).await?;
    let again = fixture.get(&format!("{PAGE}/bindings"), &viewer).await?;
    assert_eq!(again.status(), StatusCode::OK);
    let bound = row(&bindings, "02:00:00:00:10:03").ok_or("binding row")?;
    assert!(bound.contains("192.0.2.23"), "the lease renders: {bound}");
    assert!(
        bound.contains("phone-registered"),
        "the lease's own name stands in: {bound}"
    );
    let warned: Vec<String> = captured
        .lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains("DHCP page: device names unavailable"))
        .collect();
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned
            .iter()
            .all(|line| line.contains("router=home") && line.contains("error=")),
        "{warned:?}"
    );
    Ok(())
}
