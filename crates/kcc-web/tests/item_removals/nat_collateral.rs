//! A port forward that another forward extends names no one row: its removal is refused and
//! nothing is sent, and the longer forward is removed alone.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_i18n::{keys, locale::Locale};

    use crate::{
        kinds::sent,
        support::{
            outcome::TestResult,
            page::{said, text},
            web::Fixture,
        },
    };

    /// The removal of `tcp ISP 8080 192.0.2.5`.
    const SHORTER: &str =
        "/ui/r/home/nat/forward/remove?interface=ISP&target=192.0.2.5&protocol=tcp&port=8080";

    /// The removal of the same forward with the translated port 80.
    const LONGER: &str =
        "/ui/r/home/nat/forward/remove?interface=ISP&target=192.0.2.5&protocol=tcp&port=8080&to=80";

    /// Todo 36 (NAT-1): removing a forward that another forward extends is refused.
    ///
    /// The refusal says to remove the longer forward first and nothing is sent for it;
    /// removing the longer one is sent alone and the shorter stays.
    #[tokio::test]
    async fn a_forward_that_a_longer_row_extends_is_refused_and_nothing_is_sent() -> TestResult {
        let fixture = Fixture::new().await?;
        for line in [
            "ip static tcp ISP 8080 192.0.2.5",
            "ip static tcp ISP 8080 192.0.2.5 80",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let operator = fixture.login("operator").await?;
        let before = sent(fixture.handle());
        let done = said(Locale::En, keys::WEB_KIT_DONE_UNSAVED);

        let refused = text(fixture.post(SHORTER, &operator, "").await?).await?;

        assert!(!refused.contains(&done), "{refused}");
        assert!(
            refused.contains(&said(Locale::En, keys::WEB_NAT_REMOVE_LONGER_FIRST)),
            "the refusal names its cause: {refused}"
        );
        assert!(
            !refused.contains(&said(Locale::En, keys::WEB_KIT_FAILED)),
            "not the generic failure: {refused}"
        );
        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        let removed = text(fixture.post(LONGER, &operator, "").await?).await?;
        assert!(removed.contains(&done), "{removed}");
        assert_eq!(
            sent(fixture.handle()).split_off(before.len()),
            ["no ip static tcp ISP 8080 192.0.2.5 80"]
        );
        let config = fixture.handle().running_config_text();
        assert!(
            config
                .lines()
                .any(|line| line.trim() == "ip static tcp ISP 8080 192.0.2.5"),
            "the shorter forward stays: {config}"
        );
        Ok(())
    }
}
