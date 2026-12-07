//! Removing the filter assigned to a client on the filtering tab: the row names the client,
//! the confirmation is typed back, and only that client's row of that kind goes.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::FaultInjection;

use super::dns_entries::sent;
use crate::support::{
    outcome::TestResult,
    page::{en_with, form, said, text},
    web::Fixture,
};

/// The filtering tab under test.
const TAB: &str = "/ui/r/home/dns/filtering";

/// The removal of the first client's preset, as the tab writes it.
const FIRST: &str =
    "/ui/r/home/dns/remove/assignment?host=02:00:00:00:25:01&kind=preset&name=preset-1";

/// The confirmation answer typing the client's address.
fn typed(host: &str) -> String {
    form(&[("object", host), ("confirm", "yes"), ("confirm_name", host)])
}

/// A fixture whose router assigns `preset-1` to two clients.
async fn holding(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(faults).await?;
    for line in [
        "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1",
        "dns-proxy filter assign host preset 02:00:00:00:25:02 preset-1",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// Each listed client has Remove for a role that may change it and none for a viewer.
#[tokio::test]
async fn each_client_row_offers_remove_to_a_role_that_may_change_it() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    for (account, shown) in [("viewer", false), ("operator", true)] {
        let browser = fixture.login(account).await?;

        let page = text(fixture.get(TAB, &browser).await?).await?;

        assert!(page.contains("02:00:00:00:25:02"), "{account}: {page}");
        assert_eq!(
            page.contains("remove/assignment?host=02%3A00%3A00%3A00%3A25%3A01"),
            shown,
            "{account}: {page}"
        );
    }
    Ok(())
}

/// A removal needs the role, the CSRF token and the client typed back; it sends one line
/// naming that client's preset and leaves the neighbour's row.
#[tokio::test]
async fn a_client_filter_is_removed_once_typed_back_and_the_neighbour_stays() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let viewer = fixture.login("viewer").await?;
    let answer = typed("02:00:00:00:25:01");
    let unsent = sent(fixture.handle());

    let forbidden = fixture.post(FIRST, &viewer, &answer).await?;
    let mistyped = fixture
        .post(
            FIRST,
            &operator,
            &form(&[
                ("object", "02:00:00:00:25:01"),
                ("confirm", "yes"),
                ("confirm_name", "02:00:00:00:25:02"),
            ]),
        )
        .await?;
    let forged = fixture
        .post_without_token(FIRST, &operator, &answer)
        .await?;
    let removed = text(fixture.post(FIRST, &operator, &answer).await?).await?;

    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert_eq!(mistyped.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    assert!(
        removed.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
        "{removed}"
    );
    let config = fixture.handle().running_config_text();
    assert!(!config.contains("02:00:00:00:25:01 preset-1"), "{config}");
    assert!(config.contains("02:00:00:00:25:02 preset-1"), "{config}");
    let new: Vec<String> = sent(fixture.handle()).split_off(unsent.len());
    assert_eq!(
        new,
        ["no dns-proxy filter assign host preset 02:00:00:00:25:01"]
    );
    assert_eq!(
        fixture.outcomes("web.dns_assignment_remove")?,
        ["forbidden", "validation_failed", "success"]
    );
    Ok(())
}

/// A client the router does not list, or a filter it does not hold, is 404 and sends nothing.
#[tokio::test]
async fn an_unlisted_client_or_another_filter_is_not_found() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let before = sent(fixture.handle());
    for address in [
        "/ui/r/home/dns/remove/assignment?host=02:00:00:00:25:09&kind=preset&name=preset-1",
        "/ui/r/home/dns/remove/assignment?host=02:00:00:00:25:01&kind=preset&name=preset-2",
        "/ui/r/home/dns/remove/assignment?host=02:00:00:00:25:01&kind=profile&name=preset-1",
    ] {
        let response = fixture
            .post(address, &operator, &typed("02:00:00:00:25:01"))
            .await?;

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{address}");
    }
    let malformed = fixture
        .post(
            "/ui/r/home/dns/remove/assignment?host=02:00:00:00:25:01&kind=other&name=preset-1",
            &operator,
            &typed("02:00:00:00:25:01"),
        )
        .await?;
    assert_eq!(malformed.status(), StatusCode::NOT_FOUND);
    assert_eq!(sent(fixture.handle()), before, "nothing sent");
    Ok(())
}

/// A router that ignores the removal is reported not applied: the neighbour holding the same
/// preset does not verify it.
#[tokio::test]
async fn an_ignored_removal_is_not_reported_done() -> TestResult {
    let fixture = holding(FaultInjection::default().silent_noop_path("parse")).await?;
    let operator = fixture.login("operator").await?;

    let body = text(
        fixture
            .post(FIRST, &operator, &typed("02:00:00:00:25:01"))
            .await?,
    )
    .await?;

    let failed = en_with(
        keys::WEB_KIT_VERIFICATION_FAILED,
        &[("field", "/filter/assign/host/preset")],
    );
    assert!(body.contains(&failed), "{body}");
    assert!(!body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)));
    Ok(())
}
