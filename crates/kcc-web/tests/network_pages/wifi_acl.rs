//! The wireless access lists page.
//!
//! What each role sees, the type set and read back, a client address added and removed from
//! its own list only, values refused before anything is sent, and the changes that can shut
//! a client out asking first and running inside the fail-safe timer.

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::support::{
    asked::{asks_first, runs_in_timer},
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/wifi/acl";

/// The access point included in the segment kcc reaches the router through, as a query value.
const MANAGED: &str = "WifiMaster0%2FAccessPoint0";

/// The access point no segment includes, as a query value.
const OTHER: &str = "WifiMaster1%2FAccessPoint0";

/// The lines of a router whose two access points both list the client `...:01`.
fn listed(fixture: &Fixture) {
    for line in [
        "interface WifiMaster0/AccessPoint0 mac access-list type deny",
        "interface WifiMaster0/AccessPoint0 mac access-list address 02:00:00:00:00:01",
        "interface WifiMaster1/AccessPoint0 mac access-list type permit",
        "interface WifiMaster1/AccessPoint0 mac access-list address 02:00:00:00:00:01",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

#[tokio::test]
async fn each_role_sees_the_lists_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let add = format!("hx-get=\"/ui/r/home/wifi/acl/add?interface={MANAGED}\"");
    let remove = format!(
        "/ui/r/home/wifi/acl/remove?interface={MANAGED}&#38;address=02%3A00%3A00%3A00%3A00%3A01"
    );
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        for shown in [
            en(keys::WEB_WIFI_ACL_TITLE),
            "WifiMaster0/AccessPoint0".to_owned(),
            "Bridge0".to_owned(),
            en(keys::WEB_WIFI_ACL_DENY),
            en(keys::WEB_WIFI_ACL_PERMIT),
            "02:00:00:00:00:01".to_owned(),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        assert_eq!(page.contains(&add), changes, "{account} add");
        assert_eq!(page.contains(&remove), changes, "{account} remove");
    }
    let viewer = fixture.login("viewer").await?;
    for (path, body) in [
        (
            format!("{PAGE}/type?interface={MANAGED}"),
            form(&[("mode", "none")]),
        ),
        (
            format!("{PAGE}/add?interface={MANAGED}"),
            form(&[("address", "02:00:00:00:00:cc")]),
        ),
        (
            format!("{PAGE}/clear?interface={MANAGED}"),
            form(&[
                ("object", "WifiMaster0/AccessPoint0"),
                ("confirm", "yes"),
                ("confirm_name", "WifiMaster0/AccessPoint0"),
            ]),
        ),
        (
            format!("{PAGE}/remove?interface={MANAGED}&address=02%3A00%3A00%3A00%3A00%3A01"),
            form(&[
                ("object", "02:00:00:00:00:01"),
                ("confirm", "yes"),
                ("confirm_name", "02:00:00:00:00:01"),
            ]),
        ),
    ] {
        let denied = fixture.post(&path, &viewer, &body).await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn an_address_is_added_to_its_own_list_and_a_bad_one_is_refused() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/add?interface={OTHER}");

    // A listed address, a multicast one and text are refused before anything is sent.
    let before = fixture.handle().running_config_text();
    let multicast = format!("{}:00:5e:00:00:01", "01");
    for (typed, rule) in [
        ("02:00:00:00:00:01", keys::WEB_WIFI_ACL_ERROR_EXISTS),
        (multicast.as_str(), keys::WEB_WIFI_ACL_ERROR_ADDRESS),
        ("not an address", keys::WEB_WIFI_ACL_ERROR_ADDRESS),
    ] {
        let refused = fixture
            .post(&path, &operator, &form(&[("address", typed)]))
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{typed}"
        );
        assert!(text(refused).await?.contains(&en(rule)), "{typed}");
    }
    assert_eq!(
        fixture.handle().running_config_text(),
        before,
        "nothing sent"
    );

    // The access point outside the management path takes it as a plain write.
    let done = text(
        fixture
            .post(&path, &operator, &form(&[("address", "02:00:00:00:00:AA")]))
            .await?,
    )
    .await?;
    assert!(done.contains("data-tone=\"success\""), "{done}");
    assert!(
        done.contains("id=\"acl-region\""),
        "the lists are read back"
    );
    let running = fixture.handle().running_config_text();
    let lines: Vec<&str> = running.lines().collect();
    let other = lines
        .iter()
        .position(|line| *line == "interface WifiMaster1/AccessPoint0")
        .ok_or("the other access point")?;
    assert!(
        lines
            .iter()
            .skip(other)
            .take_while(|line| **line != "!")
            .any(|line| line.trim() == "mac access-list address 02:00:00:00:00:aa"),
        "{running}"
    );
    assert!(fixture.audited("web.wifi_acl_add", "success")?);
    Ok(())
}

#[tokio::test]
async fn a_removal_takes_the_address_from_its_own_list_only() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/remove?interface={OTHER}&address=02%3A00%3A00%3A00%3A00%3A01");
    let asked = text(fixture.get(&path, &operator).await?).await?;
    assert!(
        asked.contains(&en_with(
            keys::WEB_WIFI_ACL_REMOVE_TITLE,
            &[("name", "02:00:00:00:00:01")]
        )),
        "{asked}"
    );
    let wrong = fixture
        .post(
            &path,
            &operator,
            &form(&[
                ("object", "02:00:00:00:00:01"),
                ("confirm", "yes"),
                ("confirm_name", "02:00:00:00:00:02"),
            ]),
        )
        .await?;
    assert_eq!(
        wrong.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a mistyped address"
    );

    let done = text(
        fixture
            .post(
                &path,
                &operator,
                &form(&[
                    ("object", "02:00:00:00:00:01"),
                    ("confirm", "yes"),
                    ("confirm_name", "02:00:00:00:00:01"),
                ]),
            )
            .await?,
    )
    .await?;

    assert!(done.contains("data-tone=\"success\""), "{done}");
    let running = fixture.handle().running_config_text();
    let lines: Vec<&str> = running.lines().collect();
    let other = lines
        .iter()
        .position(|line| *line == "interface WifiMaster1/AccessPoint0")
        .ok_or("the other access point")?;
    assert!(
        !lines
            .iter()
            .skip(other)
            .take_while(
                |line| line.starts_with(' ') || **line == "interface WifiMaster1/AccessPoint0"
            )
            .any(|line| line.contains("address")),
        "{running}"
    );
    assert!(
        running.contains("address 02:00:00:00:00:01"),
        "the managed list keeps it: {running}"
    );
    Ok(())
}

#[tokio::test]
async fn a_change_that_can_shut_a_client_out_asks_first_and_runs_inside_the_timer() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let admin = fixture.login("admin").await?;
    // The managed access point is on a blacklist: adding a client to it can shut it out.
    let path = format!("{PAGE}/add?interface={MANAGED}");
    let pairs = [("address", "02:00:00:00:00:BB")];
    let confirm = asks_first(&fixture, &admin, (&path, &pairs)).await?;
    assert!(confirm.contains("wifi/acl/add"), "{confirm}");
    runs_in_timer(&fixture, &admin, (&path, &pairs), "router").await?;
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("address 02:00:00:00:00:bb")
    );
    Ok(())
}

#[tokio::test]
async fn an_address_listed_on_another_interface_is_not_removed_from_this_one() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    assert!(
        fixture.handle().configure(
            "interface WifiMaster0/AccessPoint0 mac access-list address 02:00:00:00:00:09"
        )
    );
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/remove?interface={OTHER}&address=02%3A00%3A00%3A00%3A00%3A09");
    let before = fixture.handle().running_config_text();

    let refused = fixture
        .post(
            &path,
            &operator,
            &form(&[
                ("object", "02:00:00:00:00:09"),
                ("confirm", "yes"),
                ("confirm_name", "02:00:00:00:00:09"),
            ]),
        )
        .await?;

    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    assert_eq!(fixture.handle().running_config_text(), before);
    Ok(())
}
