//! What a DNS server change on the Web names: a removal names exactly the listed row,
//! and an add without a format is the router's default one.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FaultInjection, Handle};
use serde_json::json;

use crate::support::{
    outcome::TestResult,
    page::{en_with, form, said, text},
    web::Fixture,
};

/// The DNS page under test.
const PAGE: &str = "/ui/r/home/dns";

/// The plain server the router lists.
const PLAIN: &str = "ip name-server 192.0.2.53";

/// The removal address of [`PLAIN`], as the page writes it.
const PLAIN_REMOVE: &str = "/ui/r/home/dns/server/remove?protocol=plain&server=192.0.2.53";

/// The configuration lines the router was sent: every parser line but the reads.
fn sent(router: &Handle) -> usize {
    router
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .map(|line| line.is_none_or(|found| !found.starts_with("show ")))
                .collect::<Vec<_>>()
        })
        .filter(|written| *written)
        .count()
}

/// Todo 25: a removal naming a port, domain or interface the listed row lacks is 404.
///
/// Nothing is sent: the typed confirmation names exactly the row it removes.
#[tokio::test]
async fn a_removal_naming_arguments_the_row_lacks_is_not_found() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure(PLAIN));
    let operator = fixture.login("operator").await?;
    drop(fixture.get(PAGE, &operator).await?);
    let before = sent(fixture.handle());
    let answer = form(&[
        ("object", "192.0.2.53"),
        ("confirm", "yes"),
        ("confirm_name", "192.0.2.53"),
    ]);
    for extra in ["&interface=ISP", "&port=853", "&domain="] {
        let address = format!("{PLAIN_REMOVE}{extra}");

        let response = fixture.post(&address, &operator, &answer).await?;

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{extra}");
    }
    assert_eq!(sent(fixture.handle()), before, "nothing sent");
    assert!(fixture.handle().running_config_text().contains(PLAIN));
    Ok(())
}

/// Todo 25: a plain server the router lists as its address alone is removable, but a
/// router that ignores the removal is reported not applied, never done.
#[tokio::test]
async fn a_server_listed_as_its_address_alone_is_not_reported_removed() -> TestResult {
    let faults = FaultInjection::default()
        .silent_noop_path("parse")
        .rc_override("/ip/name-server", json!(["192.0.2.53"]));
    let fixture = Fixture::with_faults(faults).await?;
    let operator = fixture.login("operator").await?;
    let answer = form(&[
        ("object", "192.0.2.53"),
        ("confirm", "yes"),
        ("confirm_name", "192.0.2.53"),
    ]);

    let response = fixture.post(PLAIN_REMOVE, &operator, &answer).await?;

    let body = text(response).await?;
    let failed = en_with(
        keys::WEB_KIT_VERIFICATION_FAILED,
        &[("field", "show/rc/ip/name-server")],
    );
    assert!(body.contains(&failed), "{body}");
    assert!(!body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)));
    assert_eq!(
        fixture.outcomes("web.dns_server_remove")?,
        ["verification_failed"]
    );
    Ok(())
}

/// Todo 25: a DNS-over-HTTPS server added with an empty format gets the default `dnsm`.
///
/// On a router that ignores the write, the same URL held as `json` is reported not
/// applied.
#[tokio::test]
async fn a_doh_server_without_a_format_beside_another_format_is_not_applied() -> TestResult {
    let fixture = Fixture::with_faults(FaultInjection::default().silent_noop_path("parse")).await?;
    let url = "https://doh-1.example.invalid/dns-query";
    assert!(
        fixture
            .handle()
            .configure(&format!("dns-proxy https upstream {url} json"))
    );
    let operator = fixture.login("operator").await?;
    let https = form(&[("kind", "https"), ("url", url), ("format", "")]);

    let response = fixture
        .post(&format!("{PAGE}/form/server"), &operator, &https)
        .await?;

    let body = text(response).await?;
    let failed = en_with(
        keys::WEB_KIT_VERIFICATION_FAILED,
        &[("field", "/https/upstream")],
    );
    assert!(body.contains(&failed), "{body}");
    assert!(!body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)));
    Ok(())
}
