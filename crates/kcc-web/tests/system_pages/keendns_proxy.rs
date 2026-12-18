//! Publishing a web application from the KeenDNS page and changing its destination: what is
//! asked first, what is sent, what a refusal leaves, and what the page says when a line fails.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, header_text, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/keendns";

/// The fields of an addition of the entry `blog`, asking for `mode`.
fn fields(mode: &'static str) -> [(&'static str, &'static str); 8] {
    [
        ("name", "blog"),
        ("protocol", "http"),
        ("host", "192.0.2.40"),
        ("port", "8080"),
        ("ssl_redirect", "on"),
        ("ndns_domain", "on"),
        ("mode", mode),
        ("confirm", "yes"),
    ]
}

#[tokio::test]
async fn an_entry_is_published_after_asking_built_first_and_read_back() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/proxy");
    let mut asked = fields("password").to_vec();
    asked.retain(|(name, _value)| *name != "confirm");
    let first = fixture.post(&path, &operator, &form(&asked)).await?;
    assert_eq!(
        header_text(&first, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "management asks first"
    );
    drop(text(first).await?);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ip http proxy blog"),
        "nothing before the confirmation"
    );

    let page = text(
        fixture
            .post(&path, &operator, &form(&fields("password")))
            .await?,
    )
    .await?;

    assert!(page.contains(&en(keys::WEB_KIT_DONE_UNSAVED)), "{page}");
    let config = fixture.handle().running_config_text();
    for line in [
        "ip http proxy blog upstream http 192.0.2.40 8080",
        "ip http proxy blog ssl redirect",
        "ip http proxy blog domain ndns",
        "ip http proxy blog auth",
        "ip http proxy blog security-level public",
    ] {
        assert!(config.contains(line), "{line}: {config}");
    }
    assert!(fixture.audited("web.keendns_proxy", "success")?);
    Ok(())
}

#[tokio::test]
async fn a_value_that_is_not_an_entry_is_refused_before_any_request() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();
    for (field, wrong) in [
        ("name", "blog one"),
        ("name", "-blog"),
        ("protocol", "ftp"),
        ("port", "0"),
        ("port", "70000"),
        ("mode", "teleport"),
    ] {
        let mut body = fields("none").to_vec();
        body.retain(|(name, _value)| *name != field);
        body.push((field, wrong));
        let refused = fixture
            .post(&format!("{PAGE}/proxy"), &operator, &form(&body))
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}={wrong}"
        );
    }
    let hostile = text(
        fixture
            .post(
                &format!("{PAGE}/proxy"),
                &operator,
                &form(&[
                    ("name", "blog"),
                    ("protocol", "http"),
                    ("host", "nas lan"),
                    ("port", "80"),
                    ("mode", "none"),
                    ("confirm", "yes"),
                ]),
            )
            .await?,
    )
    .await?;
    assert!(
        !hostile.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{hostile}"
    );
    assert!(
        !fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .any(|record| record.commands().flatten().next().is_some()),
        "no line was sent"
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_line_leaves_no_entry_and_the_page_says_so() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("security-level public", 1);
    let fixture = Fixture::with_faults(faults).await?;
    let operator = fixture.login("operator").await?;

    let page = text(
        fixture
            .post(
                &format!("{PAGE}/proxy"),
                &operator,
                &form(&fields("unrestricted")),
            )
            .await?,
    )
    .await?;

    let config = fixture.handle().running_config_text();
    assert!(!config.contains("ip http proxy blog"), "{config}");
    assert!(
        page.contains(&en_with(
            keys::DOMAINS_KEENDNS_ENTRY_REMOVED,
            &[("name", "blog")]
        )),
        "{page}"
    );
    assert!(fixture.audited("web.keendns_proxy", "rci_error")?);
    Ok(())
}

#[tokio::test]
async fn an_entry_is_changed_after_asking_and_an_unlisted_one_sends_nothing() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("ip http proxy nas"));
    assert!(
        fixture
            .handle()
            .configure("ip http proxy nas upstream http 192.0.2.41 80")
    );
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/entry/options?name=nas");
    let change = [
        ("protocol", ""),
        ("ssl_redirect", "on"),
        ("ndns_domain", ""),
    ];
    let asked = fixture.post(&path, &operator, &form(&change)).await?;
    assert_eq!(
        header_text(&asked, "hx-retarget").as_deref(),
        Some("#dialog-content")
    );
    drop(text(asked).await?);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("nas ssl redirect")
    );

    let applied = text(
        fixture
            .post(
                &path,
                &operator,
                &form(&[("ssl_redirect", "on"), ("confirm", "yes")]),
            )
            .await?,
    )
    .await?;

    assert!(
        applied.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{applied}"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ip http proxy nas ssl redirect")
    );
    assert!(fixture.audited("web.keendns_proxy_options", "success")?);
    let before = fixture.handle().request_log().len();
    for name in ["NAS", "ghost"] {
        let refused = text(
            fixture
                .post(
                    &format!("{PAGE}/entry/options?name={name}"),
                    &operator,
                    &form(&[("ssl_redirect", "off"), ("confirm", "yes")]),
                )
                .await?,
        )
        .await?;
        assert!(!refused.contains(&en(keys::WEB_KIT_DONE_UNSAVED)), "{name}");
    }
    assert!(
        !fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .any(|record| record.commands().flatten().next().is_some()),
        "no line was sent for an unlisted entry"
    );
    Ok(())
}

#[tokio::test]
async fn a_viewer_cannot_open_either_form() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    for path in [
        format!("{PAGE}/proxy"),
        format!("{PAGE}/entry/options?name=nas"),
    ] {
        let answer = fixture.get(&path, &viewer).await?;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{path}");
    }
    Ok(())
}
