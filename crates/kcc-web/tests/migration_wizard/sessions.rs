//! A run's in-memory side outlives other users' visits, and its apply's lease ends with
//! the router's recovery timer.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use kcc_app::accounts::Clock as _;
    use kcc_i18n::keys;
    use kcc_testkit::{FaultInjection, bracket::Recovery};

    use crate::{
        flow::{moved, seed_source, stream, to_preview, to_review},
        setup,
        support::{
            outcome::TestResult,
            page::{en, text},
            web::{Browser, Fixture},
        },
        window,
    };

    /// W2-02, W5-12: while an Apply holds its run's turn, another user's visits to 64
    /// run ids that are not theirs evict nothing: the apply ends on the run's session,
    /// and its changes can be committed.
    // NOT cancel-safe: the fixture applies router settings.
    #[tokio::test]
    async fn other_users_visits_do_not_evict_a_run_in_use() -> TestResult {
        let fixture = setup::fixture().await?;
        seed_source(&fixture).await?;
        let admin = fixture.login("admin").await?;
        let operator = fixture.login("operator").await?;
        let page = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &page).await?;

        let mut stall = fixture.router("ultra")?.stall();
        let path = format!("{page}/apply");
        let applying = fixture.post_form(&path, &admin, &[("confirm", "yes")]);
        tokio::pin!(applying);
        tokio::select! {
            answered = &mut applying => {
                let status = answered.map(|response| response.status());
                return Err(format!("answered while the target was held: {status:?}").into());
            }
            held = stall.held() => assert!(held, "the apply reached the target"),
        }
        for visit in 0_u32..65 {
            let foreign = format!("/ui/migrate/1700000000-{visit:016x}");
            let response = fixture.get(&foreign, &operator).await?;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{foreign}");
        }
        drop(stall);
        moved(&applying.await?, &page)?;
        let events = stream(&fixture, &admin, &page).await?;
        assert!(events.contains("event: done"), "{events}");
        moved(
            &fixture
                .post_form(&format!("{page}/results"), &admin, &[])
                .await?,
            &page,
        )?;
        let committed = fixture
            .post_form(&format!("{page}/commit"), &admin, &[])
            .await?;
        assert_eq!(committed.status(), StatusCode::OK, "kept, not 409");
        moved(&committed, &page)?;
        Ok(())
    }

    /// E-03: an applied migration nobody finishes ends with the router's recovery timer.
    ///
    /// The run then ends as rolled back by the router and the target is free for another
    /// run. The fail-safe mode the run turned on, which the router keeps across its
    /// rollback, is turned off.
    // NOT cancel-safe: the fixture applies router settings.
    #[tokio::test]
    async fn an_unfinished_apply_ends_with_the_recovery_timer() -> TestResult {
        let (fixture, clock) = window::with_router_clock(FaultInjection::default()).await?;
        seed_source(&fixture).await?;
        let admin = fixture.login("admin").await?;
        let first = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &first).await?;
        let second = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &second).await?;
        moved(
            &fixture
                .post_form(&format!("{first}/apply"), &admin, &[("confirm", "yes")])
                .await?,
            &first,
        )?;
        let events = stream(&fixture, &admin, &first).await?;
        assert!(events.contains("event: done"), "{events}");

        assert!(
            fixture.router("ultra")?.fail_safe_setting().is_some(),
            "armed"
        );

        window::outlast_window(&clock).await;
        // The run's page is answered once the expiry is done with the run.
        let report = text(fixture.get(&first, &admin).await?).await?;
        assert_eq!(
            fixture.router("ultra")?.fail_safe_setting(),
            None,
            "turned off"
        );

        moved(
            &fixture
                .post_form(&format!("{second}/apply"), &admin, &[("confirm", "yes")])
                .await?,
            &second,
        )?;
        assert_eq!(
            fixture.outcomes("web.migrate_apply")?,
            ["started", "started"],
            "the target is no longer claimed"
        );
        assert!(
            report.contains(&en(keys::MIGRATE_APPLY_ROUTER_ROLLBACK)),
            "{report}"
        );
        Ok(())
    }

    /// Applies the previewed run of `page` with the confirmation as written: the
    /// recovery-timer box is sent only when `ticked`.
    // NOT cancel-safe: the fixture applies router settings.
    async fn apply_as_written(
        fixture: &Fixture,
        browser: &Browser,
        page: &str,
        ticked: bool,
    ) -> TestResult {
        let form = if ticked {
            "confirm=yes&fail_safe=on"
        } else {
            "confirm=yes"
        };
        let kind = "application/x-www-form-urlencoded";
        let answer = fixture
            .post_body(&format!("{page}/apply"), browser, (kind, form.into()))
            .await?;
        moved(&answer, page)?;
        let events = stream(fixture, browser, page).await?;
        assert!(events.contains("event: done"), "{events}");
        Ok(())
    }

    /// An apply whose operator left the box unticked sends no timer line.
    // NOT cancel-safe: the fixture applies router settings.
    #[tokio::test]
    async fn an_unticked_apply_arms_no_timer() -> TestResult {
        let fixture = setup::fixture().await?;
        seed_source(&fixture).await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &page).await?;

        apply_as_written(&fixture, &admin, &page, false).await?;

        let timer = fixture
            .router("ultra")?
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .find(|line| Recovery::is_timer_line(line));
        assert_eq!(timer, None);
        Ok(())
    }

    /// An expiry that cannot verify the fail-safe mode is off does not record a rollback:
    /// the run's page names the command to run on the router.
    // NOT cancel-safe: the fixture applies router settings.
    #[tokio::test]
    async fn an_unverified_expiry_names_the_turn_off_command() -> TestResult {
        let faults = FaultInjection::default().fail_safe_disarm_noop(true);
        let (fixture, clock) = window::with_router_clock(faults).await?;
        seed_source(&fixture).await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &page).await?;
        apply_as_written(&fixture, &admin, &page, true).await?;

        window::outlast_window(&clock).await;
        let report = text(fixture.get(&page, &admin).await?).await?;

        assert!(
            report.contains(Recovery::FailSafeTimer.disarm()),
            "{report}"
        );
        assert!(
            !report.contains(&en(keys::MIGRATE_APPLY_ROUTER_ROLLBACK)),
            "{report}"
        );
        Ok(())
    }

    /// The open results page's renewals do not keep the session signed in, and stop
    /// reaching the router once it idles out.
    // NOT cancel-safe: the fixture applies router settings.
    #[tokio::test]
    async fn renewals_do_not_keep_an_idle_session_alive() -> TestResult {
        // The fixture signs a session out after an hour without a request.
        const STEP: u64 = 40 * 60;
        let fixture = setup::fixture().await?;
        seed_source(&fixture).await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin).await?;
        to_preview(&fixture, &admin, &page).await?;
        apply_as_written(&fixture, &admin, &page, true).await?;
        let renew = format!("{page}/keep-alive");
        let renewals = || {
            fixture.router("ultra").map(|router| {
                router
                    .request_log()
                    .iter()
                    .filter_map(|record| record.command().map(str::to_owned))
                    .filter(|line| line == "system configuration fail-safe keep-alive")
                    .count()
            })
        };
        let start = fixture.clock().unix_seconds();

        fixture.clock().set(start.saturating_add(STEP));
        let live = fixture.post_form(&renew, &admin, &[]).await?;
        assert_eq!(live.status(), StatusCode::NO_CONTENT);
        let sent = renewals()?;
        fixture
            .clock()
            .set(start.saturating_add(STEP.saturating_mul(2)));
        let idle = fixture.post_form(&renew, &admin, &[]).await?;

        assert_ne!(idle.status(), StatusCode::NO_CONTENT, "signed out");
        assert_eq!(
            renewals()?,
            sent,
            "nothing renewed for a signed-out browser"
        );
        Ok(())
    }
}
