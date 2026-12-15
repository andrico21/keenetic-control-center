//! The IPv6 binding, pinhole and UPnP pinhole pages, and the notes of an older router.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::json;

use super::{PINHOLES, RULES, listed};
use crate::support::{
    asked::{asks_first, runs_in_timer},
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

#[tokio::test]
async fn a_binding_is_applied_and_taken_off_and_the_management_segment_asks_first() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let admin = fixture.login("admin").await?;
    let bind = format!("{RULES}/bind");

    let done = text(
        fixture
            .post(
                &bind,
                &admin,
                &form(&[("list", "Wan6"), ("interface", "ISP"), ("direction", "out")]),
            )
            .await?,
    )
    .await?;
    assert!(done.contains("data-tone=\"success\""), "{done}");
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ipv6 access-group Wan6 out")
    );

    let unbind = format!("{RULES}/unbind?interface=ISP&list=Wan6&direction=out");
    let off = text(fixture.post(&unbind, &admin, &form(&[])).await?).await?;
    assert!(off.contains("data-tone=\"success\""), "{off}");
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ipv6 access-group Wan6 out")
    );

    let pairs = [
        ("list", "Wan6"),
        ("interface", "Bridge0"),
        ("direction", "in"),
    ];
    let confirm = asks_first(&fixture, &admin, (&bind, &pairs)).await?;
    assert!(confirm.contains("ipv6/bind"), "{confirm}");
    runs_in_timer(&fixture, &admin, (&bind, &pairs), "router").await?;
    Ok(())
}

#[tokio::test]
async fn a_pinhole_is_opened_and_closed_and_a_bad_host_is_refused() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let operator = fixture.login("operator").await?;
    let path = format!("{PINHOLES}/new");
    let before = fixture.handle().running_config_text();
    let refused = fixture
        .post(&path, &operator, &form(&[("mac", "02:00:00:00:00")]))
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(refused)
            .await?
            .contains(&en(keys::WEB_NAT_IPV6_ERROR_MAC))
    );
    assert_eq!(
        fixture.handle().running_config_text(),
        before,
        "nothing sent"
    );

    let done = text(
        fixture
            .post(
                &path,
                &operator,
                &form(&[
                    ("mac", "02:00:00:00:00:02"),
                    ("protocol", "udp"),
                    ("port", "5000"),
                ]),
            )
            .await?,
    )
    .await?;
    assert!(done.contains("data-tone=\"success\""), "{done}");
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ipv6 static udp 02:00:00:00:00:02 5000")
    );

    let removal = format!("{PINHOLES}/remove?mac=02:00:00:00:00:01&protocol=tcp&port=80");
    let off = text(fixture.post(&removal, &operator, &form(&[])).await?).await?;
    assert!(off.contains("data-tone=\"success\""), "{off}");
    let running = fixture.handle().running_config_text();
    assert!(!running.contains("tcp 02:00:00:00:00:01 80"), "{running}");
    assert!(
        running.contains("udp 02:00:00:00:00:02 5000"),
        "the other pinhole stays"
    );
    Ok(())
}

#[tokio::test]
async fn the_upnp_pinholes_are_listed_read_only() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture(
            "upnp/pinhole",
            json!({"entry": [{"address": "2001:db8::40", "bytes": 1_u8, "description": "pinhole-1", "index": 1_u8,
                "interface": "ISP", "packets": 1_u8, "policy": "permit", "port": 40_000_u32, "protocol": "udp"}]}),
        )
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let admin = fixture.login("admin").await?;

    let page = text(fixture.get("/ui/r/home/firewall/ipv6/upnp", &admin).await?).await?;

    assert!(
        page.contains("pinhole-1") && page.contains("2001:db8::40"),
        "{page}"
    );
    assert!(
        !page.contains("remove"),
        "a UPnP pinhole offers no removal: {page}"
    );
    Ok(())
}

#[tokio::test]
async fn an_older_router_shows_a_note_in_place_of_what_its_firmware_lacks() -> TestResult {
    let fake = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V4_3)?)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let admin = fixture.login("admin").await?;

    for (path, key) in [
        (RULES, keys::WEB_FIREWALL_IPV6_MISSING),
        (
            "/ui/r/home/firewall/ipv6/bindings",
            keys::WEB_FIREWALL_IPV6_MISSING,
        ),
        (
            "/ui/r/home/firewall/ipv6/upnp",
            keys::WEB_FIREWALL_IPV6_UPNP_MISSING,
        ),
    ] {
        let page = text(fixture.get(path, &admin).await?).await?;
        assert!(page.contains(&en(key)), "{path}: {page}");
    }
    let pinholes = fixture.get(PINHOLES, &admin).await?;
    assert_eq!(
        pinholes.status(),
        StatusCode::OK,
        "pinholes exist on every line"
    );
    Ok(())
}

/// An addition a longer listed rule or pinhole hides is refused in the words of an addition
/// (the key of its own, not the removal's), and nothing is sent.
#[tokio::test]
async fn an_addition_a_longer_listed_row_hides_is_refused_in_the_words_of_an_addition() -> TestResult
{
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().running_config_text();
    let hidden = en(keys::DOMAINS_ITEM_HIDDEN);

    let rule = text(
        fixture
            .post(
                &format!("{RULES}/rule/new"),
                &operator,
                &form(&[
                    ("list", "Wan6"),
                    ("action", "permit"),
                    ("protocol", "tcp"),
                    ("source", "any"),
                    ("destination", "any"),
                ]),
            )
            .await?,
    )
    .await?;
    let pinhole = text(
        fixture
            .post(
                &format!("{PINHOLES}/new"),
                &operator,
                &form(&[("mac", "02:00:00:00:00:01"), ("protocol", "tcp")]),
            )
            .await?,
    )
    .await?;

    for answer in [rule, pinhole] {
        assert!(answer.contains("data-tone=\"error\""), "{answer}");
        assert!(answer.contains(&hidden), "{answer}");
    }
    assert_eq!(
        fixture.handle().running_config_text(),
        before,
        "nothing sent"
    );
    Ok(())
}
