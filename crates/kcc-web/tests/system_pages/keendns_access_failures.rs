//! A refused line of an access mode of a published entry never publishes it, and the page says
//! what the router holds.

use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::support::{
    outcome::TestResult,
    page::{en_with, form, text},
    web::Fixture,
};

/// The mode dialog of the entry `blog`.
const PATH: &str = "/ui/r/home/system/keendns/entry/mode?name=blog";

#[tokio::test]
async fn a_refused_line_of_an_access_mode_never_publishes_the_entry_and_says_so() -> TestResult {
    for (refused, left) in [
        (
            "ip http proxy blog auth",
            keys::DOMAINS_KEENDNS_ACCESS_UNCHANGED,
        ),
        (
            "security-level public",
            keys::DOMAINS_KEENDNS_ACCESS_RESTORED,
        ),
    ] {
        let fixture =
            Fixture::with_faults(FaultInjection::default().fail_parse_matching(refused, 1)).await?;
        assert!(fixture.handle().configure("ip http proxy blog"));
        let operator = fixture.login("operator").await?;

        let page = text(
            fixture
                .post(
                    PATH,
                    &operator,
                    &form(&[("mode", "password"), ("confirm", "yes")]),
                )
                .await?,
        )
        .await?;

        let config = fixture.handle().running_config_text();
        assert!(
            !config.contains("blog security-level public"),
            "{refused}: published: {config}"
        );
        assert!(!config.contains("blog auth"), "{refused}: {config}");
        assert!(
            page.contains(&en_with(left, &[("name", "blog")])),
            "{refused}: {page}"
        );
        assert!(
            fixture.audited("web.keendns_access_mode", "rci_error")?,
            "{refused}"
        );
    }
    Ok(())
}
