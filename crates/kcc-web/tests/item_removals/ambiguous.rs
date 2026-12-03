//! A key that two rows of the router carry names no row: the removal is refused and nothing is
//! sent for it, while the removal of the lease the router lists once is sent.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_i18n::{keys, locale::Locale};
    use kcc_testkit::FaultInjection;
    use serde_json::json;

    use crate::{
        kinds::{sent, typed},
        support::{
            outcome::TestResult,
            page::{said, text},
            web::Fixture,
        },
    };

    /// Todo 36: a lease the router lists twice is not removed, and the removal of the one it lists
    /// once is sent (the router lists it from its planted rows, so the read-back is not what this
    /// test is about).
    #[tokio::test]
    async fn a_lease_listed_twice_is_not_removed() -> TestResult {
        let faults = FaultInjection::default().rc_override(
            "/ip/dhcp/host",
            json!([
                {"mac": "02:00:00:00:36:01", "ip": "192.0.2.50"},
                {"mac": "02:00:00:00:36:01", "ip": "192.0.2.51"},
                {"mac": "02:00:00:00:36:02", "ip": "192.0.2.52"},
            ]),
        );
        let fixture = Fixture::with_faults(faults).await?;
        let operator = fixture.login("operator").await?;
        let twice = "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A01";
        let once = "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A02";
        let before = sent(fixture.handle());

        let refused = text(
            fixture
                .post(
                    twice,
                    &operator,
                    &typed("02:00:00:00:36:01", "02:00:00:00:36:01"),
                )
                .await?,
        )
        .await?;

        assert!(
            !refused.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
            "{refused}"
        );
        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        drop(
            text(
                fixture
                    .post(
                        once,
                        &operator,
                        &typed("02:00:00:00:36:02", "02:00:00:00:36:02"),
                    )
                    .await?,
            )
            .await?,
        );
        assert_eq!(
            sent(fixture.handle()).split_off(before.len()),
            ["no ip dhcp host 02:00:00:00:36:02"]
        );
        Ok(())
    }
}
