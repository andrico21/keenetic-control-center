//! An edit of a dynamic DNS profile sends only what the user changed: a service kcc cannot set
//! is kept, a service is cleared only by its own choice and a change of letter case is sent.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use super::ddns_changes::sent;
use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/ddns";

/// A router with the profile `gamma` of `service`, a domain, an account and `more` lines.
pub(crate) async fn with_gamma(service: &str, more: &[&str]) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(FaultInjection::default()).await?;
    let lines = [
        format!("dyndns profile gamma type {service}"),
        "dyndns profile gamma domain gamma.example.invalid".to_owned(),
        "dyndns profile gamma username user-1".to_owned(),
    ];
    for line in lines.iter().map(String::as_str).chain(more.iter().copied()) {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// The fields of the Edit dialog for `gamma` as a browser submits them, with the fields of
/// `changed` in place of the ones they name.
pub(crate) fn submitted<'text>(
    service: &'text str,
    changed: &[(&'text str, &'text str)],
) -> Vec<(&'text str, &'text str)> {
    let mut fields = vec![
        ("name", "gamma"),
        ("service", service),
        ("domain", "gamma.example.invalid"),
        ("username", "user-1"),
        ("url", ""),
        ("secret", ""),
        ("secret_again", ""),
        ("days", ""),
        ("hours", ""),
        ("minutes", ""),
    ];
    fields.retain(|(name, _)| !changed.iter().any(|(other, _)| other == name));
    fields.extend_from_slice(changed);
    fields
}

/// Posts an Edit of `gamma` and answers whether the page reported success.
pub(crate) async fn edit(
    fixture: &Fixture,
    fields: &[(&str, &str)],
) -> TestResult<(StatusCode, String)> {
    let operator = fixture.login("operator").await?;
    let answer = fixture
        .post(&format!("{PAGE}/edit"), &operator, &form(fields))
        .await?;
    let status = answer.status();
    Ok((status, text(answer).await?))
}

/// Posts an Edit of `gamma` and answers the page.
pub(crate) async fn edit_page(fixture: &Fixture, fields: &[(&str, &str)]) -> TestResult<String> {
    Ok(edit(fixture, fields).await?.1)
}

/// The value of the option of the Edit dialog of the profile `name` labelled `label`, when it
/// has one.
pub(crate) async fn option_labelled(
    fixture: &Fixture,
    name: &str,
    label: &str,
) -> TestResult<Option<String>> {
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get(&format!("{PAGE}/edit?name={name}"), &operator)
            .await?,
    )
    .await?;
    let closing = format!(">{label}</option>");
    let option = dialog
        .split_once(&closing)
        .and_then(|(head, _rest)| head.rsplit_once("<option value=\""))
        .and_then(|(_before, option)| option.split('"').next());
    Ok(option.map(str::to_owned))
}

/// A profile whose service kcc cannot set is edited like any other.
///
/// The dialog offers its service as the chosen one, and neither that value nor an empty one,
/// which a page without the option would submit, clears the service.
#[tokio::test]
async fn editing_a_profile_whose_service_kcc_cannot_set_keeps_the_service() -> TestResult {
    for service in ["dynu", "regru", "rucenter"] {
        let fixture = with_gamma(service, &[]).await?;
        let operator = fixture.login("operator").await?;
        let dialog = text(
            fixture
                .get(&format!("{PAGE}/edit?name=gamma"), &operator)
                .await?,
        )
        .await?;
        assert!(
            dialog.contains(&format!("<option value=\"{service}\" selected>")),
            "{service} is the chosen option: {dialog}"
        );

        let mut seen = 0;
        for (round, chosen) in [service, ""].into_iter().enumerate() {
            let domain = format!("gamma-{round}.example.invalid");
            let (status, page) = edit(&fixture, &submitted(chosen, &[("domain", &domain)])).await?;
            assert_eq!(status, StatusCode::OK, "{service}/{chosen}: {page}");
            assert!(page.contains("data-tone=\"success\""), "{service}: {page}");
            let lines = sent(&fixture);
            let new: Vec<&String> = lines.iter().skip(seen).collect();
            seen = lines.len();
            assert!(
                new.len() == 1 && new.iter().all(|line| line.contains(" domain ")),
                "{service}/{chosen}: only the domain is sent: {new:?}"
            );
            assert!(
                fixture
                    .handle()
                    .running_config_text()
                    .contains(&format!(" type {service}")),
                "{service} stays"
            );
        }

        let (status, page) = edit(
            &fixture,
            &submitted(
                "",
                &[
                    ("domain", "gamma-1.example.invalid"),
                    ("secret", "pw-1-pw-1"),
                    ("secret_again", "pw-1-pw-1"),
                ],
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{service}: {page}");
        let password: Vec<String> = sent(&fixture).into_iter().skip(seen).collect();
        assert_eq!(
            password,
            ["<secret>"],
            "{service}: only the password is sent"
        );
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains(&format!(" type {service}")),
            "{service} stays after a password change"
        );
    }
    Ok(())
}

/// A service is cleared by the choice that says so; an empty value keeps it, and a profile
/// without a service has nothing to clear.
#[tokio::test]
async fn a_service_is_cleared_only_by_its_own_choice() -> TestResult {
    let fixture = with_gamma("noip", &[]).await?;
    let label = en(keys::WEB_DDNS_SERVICE_NONE);
    let clear = option_labelled(&fixture, "gamma", &label)
        .await?
        .ok_or("a profile with a service offers to clear it")?;

    let kept = edit_page(
        &fixture,
        &submitted("", &[("domain", "kept.example.invalid")]),
    )
    .await?;
    assert!(kept.contains("data-tone=\"success\""), "{kept}");
    let lines = sent(&fixture);
    assert!(
        lines.len() == 1 && lines.iter().all(|line| line.contains(" domain ")),
        "an empty service keeps it: {lines:?}"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains(" type noip")
    );

    let cleared = edit_page(
        &fixture,
        &submitted(&clear, &[("domain", "kept.example.invalid")]),
    )
    .await?;
    assert!(cleared.contains("data-tone=\"success\""), "{cleared}");
    let both = sent(&fixture);
    assert_eq!(both.len(), 2, "{both:?}");
    assert_eq!(
        both.last().map(String::as_str),
        Some("no dyndns profile gamma type"),
        "{both:?}"
    );
    assert!(!fixture.handle().running_config_text().contains(" type "));

    assert!(
        option_labelled(&fixture, "gamma", &label).await?.is_none(),
        "nothing to clear"
    );
    let (status, nothing) = edit(
        &fixture,
        &submitted(&clear, &[("domain", "kept.example.invalid")]),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{nothing}");
    assert!(nothing.contains(&en(keys::WEB_DDNS_ERROR_NOTHING)));
    Ok(())
}

/// A change of letter case is a change: it is sent and read back, and one that comes with
/// another change is not dropped.
#[tokio::test]
async fn a_change_of_letter_case_is_sent_and_never_dropped() -> TestResult {
    let more = ["dyndns profile gamma url https://example.invalid/Path"];
    for (field, value) in [
        ("username", "User-1"),
        ("url", "https://example.invalid/path"),
        ("domain", "Gamma.example.invalid"),
    ] {
        let fixture = with_gamma("noip", &more).await?;
        let unchanged = [("url", "https://example.invalid/Path")];
        let mut changed = unchanged.to_vec();
        changed.retain(|(name, _)| *name != field);
        changed.push((field, value));
        let (status, page) = edit(&fixture, &submitted("noip", &changed)).await?;
        assert_eq!(status, StatusCode::OK, "{field}: {page}");
        assert!(page.contains("data-tone=\"success\""), "{field}: {page}");
        let lines = sent(&fixture);
        assert!(
            lines.len() == 1 && lines.iter().all(|line| line.contains(value)),
            "{field}: {lines:?}"
        );
        assert!(
            fixture.handle().running_config_text().contains(value),
            "{field} is stored as typed"
        );
    }

    let fixture = with_gamma("noip", &more).await?;
    let page = edit_page(
        &fixture,
        &submitted(
            "noip",
            &[
                ("url", "https://example.invalid/Path"),
                ("username", "User-1"),
                ("domain", "other.example.invalid"),
            ],
        ),
    )
    .await?;
    assert!(page.contains("data-tone=\"success\""), "{page}");
    let lines = sent(&fixture);
    assert!(
        lines.len() == 2
            && lines.iter().any(|line| line.contains("User-1"))
            && lines.iter().any(|line| line.contains("other.example")),
        "both changes are sent: {lines:?}"
    );
    Ok(())
}

/// A service the catalog cannot set is refused, with another change in the same submission
/// sent to nowhere: the page says it failed and the router receives nothing.
#[tokio::test]
async fn a_service_the_catalog_cannot_set_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = with_gamma("noip", &[]).await?;

    for service in ["regru", "ghost"] {
        let page = edit_page(
            &fixture,
            &submitted(service, &[("domain", "next.example.invalid")]),
        )
        .await?;

        assert!(!page.contains("data-tone=\"success\""), "{service}: {page}");
        assert_eq!(sent(&fixture), Vec::<String>::new(), "{service}");
    }
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains(" type noip")
    );
    Ok(())
}
