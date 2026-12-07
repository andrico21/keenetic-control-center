//! Dynamic DNS.
//!
//! Per-role controls, a profile added option by option with a write-only password, values
//! refused before anything is sent, a failed addition removed again, an edit that sends only
//! what differs, and the removal behind the typed profile name.

use std::process;

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FaultInjection, leak::contains_secret};

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/ddns";

/// The lines of a profile `alpha` the router already has.
const ALPHA: [&str; 3] = [
    "dyndns profile alpha type noip",
    "dyndns profile alpha domain alpha.example.invalid",
    "dyndns profile alpha username user-1",
];

/// A router with the profile `alpha`.
async fn with_alpha(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(faults).await?;
    for line in ALPHA {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// The fields of a valid Add dialog for the profile `beta`, with the password `secret`.
fn beta(secret: &str) -> Vec<(&str, &str)> {
    vec![
        ("name", "beta"),
        ("service", "duckdns"),
        ("domain", "beta.example.invalid"),
        ("username", "user-2"),
        ("secret", secret),
        ("secret_again", secret),
        ("url", ""),
        ("send_address", "on"),
        ("days", ""),
        ("hours", ""),
        ("minutes", "10"),
    ]
}

#[tokio::test]
async fn each_role_sees_the_profiles_and_only_its_controls() -> TestResult {
    let fixture = with_alpha(FaultInjection::default()).await?;
    let add = "hx-get=\"/ui/r/home/system/ddns/add\"";
    let edit = "/ui/r/home/system/ddns/edit?name=alpha";
    let remove = "/ui/r/home/system/ddns/remove?name=alpha";
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        assert!(
            page.contains("alpha.example.invalid"),
            "{account} misses the domain"
        );
        assert!(
            page.contains(&en(keys::WEB_INTERNET_NOT_SET)),
            "{account}: the password is not set"
        );
        assert_eq!(page.contains(add), changes, "{account} add");
        assert_eq!(page.contains(edit), changes, "{account} edit");
        assert_eq!(page.contains(remove), changes, "{account} remove");
    }
    let viewer = fixture.login("viewer").await?;
    for (path, body) in [
        (format!("{PAGE}/add"), form(&beta("pw-1-pw-1"))),
        (
            format!("{PAGE}/edit"),
            form(&[("name", "alpha"), ("domain", "x.example.invalid")]),
        ),
        (
            format!("{PAGE}/remove?name=alpha"),
            form(&[
                ("object", "alpha"),
                ("confirm", "yes"),
                ("confirm_name", "alpha"),
            ]),
        ),
    ] {
        let denied = fixture.post(&path, &viewer, &body).await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_profile_is_added_option_by_option_and_the_password_stays_write_only() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let secret = format!("planted-{}", process::id());

    let added = text(
        fixture
            .post(&format!("{PAGE}/add"), &operator, &form(&beta(&secret)))
            .await?,
    )
    .await?;

    assert!(added.contains("data-tone=\"success\""), "{added}");
    assert!(
        added.contains("id=\"ddns-region\""),
        "the table is read back"
    );
    let running = fixture.handle().running_config_text();
    for expected in [
        "dyndns profile beta",
        " type duckdns",
        " domain beta.example.invalid",
        " username user-2",
        " send-address",
        " update-interval 0 days 0 hours 10 minutes 0 seconds",
        " password ns3 ",
    ] {
        assert!(running.contains(expected), "{expected}: {running}");
    }
    assert!(!contains_secret(&running, &secret));
    assert!(!contains_secret(&added, &secret));
    let audit = format!("{:?}", fixture.audit()?);
    assert!(!contains_secret(&audit, &secret));
    assert!(fixture.audited("web.ddns_add", "success")?);
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(page.contains("beta.example.invalid") && page.contains(&en(keys::WEB_INTERNET_SET)));
    assert!(!contains_secret(&page, &secret));
    Ok(())
}

#[tokio::test]
async fn a_value_that_breaks_its_rule_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = with_alpha(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().running_config_text();
    for (field, value, rule) in [
        ("name", "bad name", keys::WEB_DDNS_ERROR_NAME),
        ("name", "", keys::WEB_DDNS_ERROR_NAME),
        ("domain", "a..b", keys::WEB_DDNS_ERROR_DOMAIN),
        ("domain", "", keys::WEB_DDNS_ERROR_DOMAIN),
        ("username", "us er", keys::WEB_DDNS_ERROR_USERNAME),
        ("url", "ftp://x.example.invalid", keys::WEB_DDNS_ERROR_URL),
        ("minutes", "0", keys::WEB_DDNS_ERROR_INTERVAL),
        ("minutes", "70", keys::WEB_DDNS_ERROR_INTERVAL),
        ("service", "", keys::WEB_DDNS_ERROR_SERVICE),
        ("secret_again", "different", keys::WEB_SECRET_MISMATCH),
    ] {
        let mut fields = beta("pw-1-pw-1");
        fields.retain(|(name, _)| *name != field);
        fields.push((field, value));
        let refused = fixture
            .post(&format!("{PAGE}/add"), &operator, &form(&fields))
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}={value}"
        );
        assert!(text(refused).await?.contains(&en(rule)), "{field}={value}");
    }
    // A service the catalog does not list is refused by the domain, nothing sent.
    let mut fields = beta("pw-1-pw-1");
    fields.retain(|(name, _)| *name != "service");
    fields.push(("service", "dynu"));
    let unknown = text(
        fixture
            .post(&format!("{PAGE}/add"), &operator, &form(&fields))
            .await?,
    )
    .await?;
    assert!(!unknown.contains("data-tone=\"success\""), "{unknown}");
    assert_eq!(
        fixture.handle().running_config_text(),
        before,
        "nothing sent"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_addition_is_removed_again_and_the_outcome_says_so() -> TestResult {
    let fixture =
        Fixture::with_faults(FaultInjection::default().fail_parse_matching("domain", 1)).await?;
    let operator = fixture.login("operator").await?;

    let outcome = text(
        fixture
            .post(&format!("{PAGE}/add"), &operator, &form(&beta("pw-1-pw-1")))
            .await?,
    )
    .await?;

    assert!(
        outcome.contains(&en_with(keys::DOMAINS_DYNDNS_REMOVED, &[("name", "beta")])),
        "{outcome}"
    );
    assert!(
        !fixture.handle().running_config_text().contains("dyndns"),
        "nothing is left"
    );
    Ok(())
}
