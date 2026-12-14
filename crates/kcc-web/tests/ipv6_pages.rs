//! The IPv6 firewall and pinhole pages against the fake router.
//!
//! What each role sees, a rule, a binding and a pinhole added and removed and read back, values
//! refused before anything is sent, and the binding that can cut kcc off asking first and running
//! inside the fail-safe timer.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ipv6_pages/more.rs"]
mod more;
#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The rules page.
pub(crate) const RULES: &str = "/ui/r/home/firewall/ipv6";

/// The pinhole page.
pub(crate) const PINHOLES: &str = "/ui/r/home/nat/ipv6";

/// A router with a list, a binding and a pinhole.
pub(crate) fn listed(fixture: &Fixture) {
    for line in [
        "ipv6 access-list Wan6 permit tcp any any port eq 443",
        "ipv6 access-list Wan6 deny ipv6 any any",
        "interface ISP ipv6 access-group Wan6 in",
        "ipv6 static tcp 02:00:00:00:00:01 80",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

#[tokio::test]
async fn each_role_sees_the_pages_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    listed(&fixture);
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        for (path, shown, add) in [
            (
                RULES,
                "Wan6",
                "hx-get=\"/ui/r/home/firewall/ipv6/rule/new\"",
            ),
            (
                "/ui/r/home/firewall/ipv6/bindings",
                "ISP",
                "hx-get=\"/ui/r/home/firewall/ipv6/bind\"",
            ),
            (
                PINHOLES,
                "02:00:00:00:00:01",
                "hx-get=\"/ui/r/home/nat/ipv6/new\"",
            ),
        ] {
            let page = text(fixture.get(path, &browser).await?).await?;
            assert!(page.contains(shown), "{account} {path} misses {shown}");
            assert_eq!(page.contains(add), changes, "{account} {path} add");
        }
    }
    let viewer = fixture.login("viewer").await?;
    for (path, body) in [
        (format!("{RULES}/rule/new"), form(&[("list", "Wan6")])),
        (
            format!("{RULES}/rule/remove?list=Wan6&rule=permit+tcp+any+any+port+eq+443"),
            form(&[]),
        ),
        (format!("{RULES}/bind"), form(&[("list", "Wan6")])),
        (
            format!("{RULES}/unbind?interface=ISP&list=Wan6&direction=in"),
            form(&[]),
        ),
        (
            format!("{PINHOLES}/new"),
            form(&[("mac", "02:00:00:00:00:02")]),
        ),
        (
            format!("{PINHOLES}/remove?mac=02:00:00:00:00:01&protocol=tcp&port=80"),
            form(&[]),
        ),
    ] {
        let denied = fixture.post(&path, &viewer, &body).await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_rule_is_added_read_back_and_a_bad_value_is_refused_before_anything_is_sent() -> TestResult
{
    let fixture = Fixture::new().await?;
    listed(&fixture);
    let operator = fixture.login("operator").await?;
    let path = format!("{RULES}/rule/new");
    let before = fixture.handle().running_config_text();
    for (field, bad, rule) in [
        (
            "source",
            "2001:db8::/129",
            keys::WEB_FIREWALL_IPV6_ERROR_ENDPOINT,
        ),
        (
            "destination",
            "not an address",
            keys::WEB_FIREWALL_IPV6_ERROR_ENDPOINT,
        ),
        ("list", "bad name", keys::WEB_ROUTING_ERROR_NAME),
    ] {
        let mut pairs = vec![
            ("list", "Lan6"),
            ("action", "permit"),
            ("protocol", "tcp"),
            ("source", "any"),
            ("destination", "2001:db8::1"),
            ("destination_port", "8080"),
        ];
        pairs.retain(|(name, _)| *name != field);
        pairs.push((field, bad));
        let refused = fixture.post(&path, &operator, &form(&pairs)).await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}"
        );
        assert!(text(refused).await?.contains(&en(rule)), "{field}");
    }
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
                    ("list", "Lan6"),
                    ("action", "permit"),
                    ("protocol", "tcp"),
                    ("source", "any"),
                    ("destination", "2001:db8::1"),
                    ("destination_port", "8080"),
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
            .contains("permit tcp any host 2001:db8::1 port eq 8080"),
        "{}",
        fixture.handle().running_config_text()
    );
    assert!(fixture.audited("web.firewall_ipv6_rule_add", "success")?);
    Ok(())
}

#[tokio::test]
async fn a_rule_is_removed_alone_and_a_rule_in_a_form_kcc_cannot_place_has_no_remove() -> TestResult
{
    let fixture = Fixture::new().await?;
    listed(&fixture);
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port lt 1024")
    );
    let operator = fixture.login("operator").await?;
    let page = text(fixture.get(RULES, &operator).await?).await?;
    assert!(
        page.contains("rule/remove?list=Wan6&#38;rule=permit+tcp+any+any+port+eq+443"),
        "{page}"
    );
    assert!(
        !page.contains("port+lt+1024"),
        "a rule kcc cannot place offers no removal: {page}"
    );
    let path = format!("{RULES}/rule/remove?list=Wan6&rule=permit+tcp+any+any+port+eq+443");
    let asked = text(fixture.get(&path, &operator).await?).await?;
    assert!(asked.contains("Wan6"), "{asked}");

    let done = text(fixture.post(&path, &operator, &form(&[])).await?).await?;

    assert!(done.contains("data-tone=\"success\""), "{done}");
    let running = fixture.handle().running_config_text();
    assert!(!running.contains("port eq 443"), "{running}");
    assert!(
        running.contains("deny ipv6 any any"),
        "the neighbour stays: {running}"
    );
    assert!(
        running.contains("port lt 1024"),
        "the unplaceable rule stays: {running}"
    );
    let gone = fixture.post(&path, &operator, &form(&[])).await?;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND, "a second removal");
    Ok(())
}
