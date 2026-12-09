//! Dynamic DNS changes: an edit that sends only what differs, in the order that never leaves
//! a profile updating half set up, and the removal behind the typed profile name.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FaultInjection, RequestRecord};

use super::ddns_edits::option_labelled;
use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/ddns";

/// A router with the profile `alpha`.
async fn with_alpha(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(faults).await?;
    for line in [
        "dyndns profile alpha type noip",
        "dyndns profile alpha domain alpha.example.invalid",
        "dyndns profile alpha username user-1",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// Every parser line the router received, in order.
pub(crate) fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret>").to_owned())
        .collect()
}

#[tokio::test]
async fn an_edit_sends_only_what_differs_and_an_unchanged_form_is_refused() -> TestResult {
    let fixture = with_alpha(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let same = [
        ("name", "alpha"),
        ("service", "noip"),
        ("domain", "alpha.example.invalid"),
        ("username", "user-1"),
        ("url", ""),
        ("secret", ""),
        ("secret_again", ""),
    ];
    let unchanged = fixture
        .post(&format!("{PAGE}/edit"), &operator, &form(&same))
        .await?;
    assert_eq!(unchanged.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(unchanged)
            .await?
            .contains(&en(keys::WEB_DDNS_ERROR_NOTHING))
    );

    let mut changed = same.to_vec();
    changed.retain(|(name, _)| *name != "domain");
    changed.push(("domain", "new.example.invalid"));
    let done = text(
        fixture
            .post(&format!("{PAGE}/edit"), &operator, &form(&changed))
            .await?,
    )
    .await?;

    assert!(done.contains("data-tone=\"success\""), "{done}");
    let running = fixture.handle().running_config_text();
    assert!(running.contains(" domain new.example.invalid"), "{running}");
    assert!(!running.contains("alpha.example.invalid"));
    assert!(running.contains(" type noip") && running.contains(" username user-1"));
    let lines = sent(&fixture);
    assert_eq!(lines.len(), 1, "one line for one changed option: {lines:?}");
    assert!(fixture.audited("web.ddns_edit", "success")?);
    Ok(())
}

#[tokio::test]
async fn a_profile_is_removed_once_its_name_is_typed_back() -> TestResult {
    let fixture = with_alpha(FaultInjection::default()).await?;
    assert!(
        fixture
            .handle()
            .configure("dyndns profile beta domain beta.example.invalid")
    );
    let operator = fixture.login("operator").await?;
    let path = format!("{PAGE}/remove?name=alpha");
    let asked = text(fixture.get(&path, &operator).await?).await?;
    assert!(
        asked.contains(&en_with(keys::WEB_DDNS_REMOVE_TITLE, &[("name", "alpha")])),
        "{asked}"
    );

    let wrong = fixture
        .post(
            &path,
            &operator,
            &form(&[
                ("object", "alpha"),
                ("confirm", "yes"),
                ("confirm_name", "beta"),
            ]),
        )
        .await?;
    assert_eq!(
        wrong.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a mistyped name"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("dyndns profile alpha")
    );

    let done = text(
        fixture
            .post(
                &path,
                &operator,
                &form(&[
                    ("object", "alpha"),
                    ("confirm", "yes"),
                    ("confirm_name", "alpha"),
                ]),
            )
            .await?,
    )
    .await?;
    assert!(done.contains("data-tone=\"success\""), "{done}");
    let running = fixture.handle().running_config_text();
    assert!(!running.contains("dyndns profile alpha"), "{running}");
    assert!(
        running.contains("dyndns profile beta"),
        "the other profile stays"
    );
    let missing = fixture
        .post(
            &format!("{PAGE}/remove?name=ghost"),
            &operator,
            &form(&[
                ("object", "ghost"),
                ("confirm", "yes"),
                ("confirm_name", "ghost"),
            ]),
        )
        .await?;
    assert_eq!(
        missing.status(),
        StatusCode::NOT_FOUND,
        "a profile the router lacks"
    );
    Ok(())
}

/// The fields of an Edit dialog for `alpha` with the service `service` and the domain `domain`.
fn edited<'text>(service: &'text str, domain: &'text str) -> Vec<(&'text str, &'text str)> {
    vec![
        ("name", "alpha"),
        ("service", service),
        ("domain", domain),
        ("username", "user-1"),
        ("url", ""),
        ("secret", ""),
        ("secret_again", ""),
    ]
}

/// A service that changes is set after the other options, and one that is cleared is
/// cleared before them, so the profile is never updating half set up.
#[tokio::test]
async fn an_edit_sets_the_service_last_and_clears_it_first() -> TestResult {
    let fixture = with_alpha(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;

    let set = text(
        fixture
            .post(
                &format!("{PAGE}/edit"),
                &operator,
                &form(&edited("duckdns", "new.example.invalid")),
            )
            .await?,
    )
    .await?;

    assert!(set.contains("data-tone=\"success\""), "{set}");
    let lines = sent(&fixture);
    let domain = lines.iter().position(|line| line.contains(" domain "));
    let service = lines.iter().position(|line| line.contains(" type duckdns"));
    assert!(
        matches!((domain, service), (Some(first), Some(then)) if first < then),
        "{lines:?}"
    );

    let before = lines.len();
    let clear = option_labelled(&fixture, "alpha", &en(keys::WEB_DDNS_SERVICE_NONE))
        .await?
        .ok_or("a profile with a service offers to clear it")?;
    let cleared = text(
        fixture
            .post(
                &format!("{PAGE}/edit"),
                &operator,
                &form(&edited(&clear, "other.example.invalid")),
            )
            .await?,
    )
    .await?;

    assert!(cleared.contains("data-tone=\"success\""), "{cleared}");
    let after: Vec<String> = sent(&fixture).into_iter().skip(before).collect();
    let cleared_service = after
        .iter()
        .position(|line| line.starts_with("no ") && line.contains(" type"));
    let changed_domain = after.iter().position(|line| line.contains(" domain "));
    assert!(
        matches!((cleared_service, changed_domain), (Some(first), Some(then)) if first < then),
        "{after:?}"
    );
    Ok(())
}
