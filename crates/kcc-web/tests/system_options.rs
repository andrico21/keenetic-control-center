//! The router options of the general page and the device page against the fake router:
//! what each role sees, a change applied and read back, the restart notice, a return to the
//! default, a value refused before anything is sent, the management confirmation of a USB
//! change and the destructive permission of a button handler.

#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::keys;
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::json;

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{en, en_with, form, header_text, text},
        web::Fixture,
    };

    /// The general page.
    const PAGE: &str = "/ui/r/home/system/general";

    /// The option dialog `slug`.
    fn option(slug: &str) -> String {
        format!("{PAGE}/option/{slug}")
    }

    /// The commands the router was sent since `before` that name `word`.
    fn sent(fixture: &Fixture, before: usize, word: &str) -> Vec<String> {
        commands_since(fixture, before)
            .into_iter()
            .filter(|command| command.contains(word))
            .collect()
    }

    #[tokio::test]
    async fn each_role_sees_the_options_and_only_its_controls() -> TestResult {
        let fixture = Fixture::with_router(
            FakeRouter::builder(Profile::default())
                .show_fixture(
                    "system/mode",
                    json!({"active": "router", "selected": "router"}),
                )
                .reached_directly()
                .build()?,
        )
        .await?;
        for (account, edits) in [("viewer", false), ("operator", true), ("admin", true)] {
            let browser = fixture.login(account).await?;
            let page = text(fixture.get(PAGE, &browser).await?).await?;
            for shown in [
                en(keys::WEB_SYSTEM_OPTIONS_TITLE),
                en(keys::WEB_SYSTEM_OPTIONS_CAPTION),
                en(keys::WEB_SYSTEM_OPTIONS_CDN),
                en(keys::WEB_SYSTEM_OPTIONS_PPE_HARDWARE),
                en(keys::WEB_SYSTEM_OPTIONS_MAX_ENTRIES),
                en(keys::WEB_SYSTEM_OPTIONS_MODE),
            ] {
                assert!(page.contains(&shown), "{account} misses {shown}");
            }
            assert_eq!(
                page.contains(&format!("hx-get=\"{}\"", option("cdn"))),
                edits,
                "{account} edit"
            );
        }
        let viewer = fixture.login("viewer").await?;
        let refused = fixture
            .post(&option("cdn"), &viewer, &form(&[("value", "disable")]))
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::FORBIDDEN,
            "the route checks too"
        );
        let dialog = fixture.get(&option("cdn"), &viewer).await?;
        assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "no dialog either");
        Ok(())
    }

    #[tokio::test]
    async fn a_cdn_change_is_read_back_and_says_the_router_must_restart() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let before = fixture.handle().request_log().len();
        let response = fixture
            .post(&option("cdn"), &operator, &form(&[("value", "non-local")]))
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            header_text(&response, "hx-trigger").as_deref(),
            Some("kcc:dialog-close")
        );
        let body = text(response).await?;
        for expected in [
            en(keys::WEB_KIT_DONE_UNSAVED),
            "id=\"router-options\" hx-swap-oob=\"true\"".to_owned(),
            en(keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE),
            en(keys::WEB_SYSTEM_OPTIONS_CDN_NON_LOCAL),
        ] {
            assert!(body.contains(&expected), "missing {expected} in {body}");
        }
        assert_eq!(
            sent(&fixture, before, "cdn"),
            ["cloud webui cdn non-local"],
            "the router got one line"
        );
        assert!(fixture.audited("web.system_cdn", "success")?, "audited");
        Ok(())
    }

    #[tokio::test]
    async fn a_zram_or_accelerator_change_says_the_router_must_restart() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        for slug in ["zram", "ppe-hardware"] {
            let response = fixture
                .post(&option(slug), &operator, &form(&[("enabled", "on")]))
                .await?;
            let body = text(response).await?;
            assert!(
                body.contains(&en(keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE)),
                "{slug}: {body}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_option_that_applies_at_once_shows_no_restart_notice() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let response = fixture
            .post(&option("caption"), &operator, &form(&[("value", "hwid")]))
            .await?;
        let body = text(response).await?;
        assert!(body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)), "{body}");
        assert!(!body.contains(&en(keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE)));
        Ok(())
    }

    #[tokio::test]
    async fn a_number_outside_its_bound_is_refused_before_anything_is_sent() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        drop(fixture.get(PAGE, &operator).await?);
        let before = fixture.handle().request_count();
        for bad in ["0", "-3", "x", "99999999999", ""] {
            let response = fixture
                .post(&option("max-entries"), &operator, &form(&[("value", bad)]))
                .await?;
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{bad:?} is refused"
            );
            let body = text(response).await?;
            assert!(
                body.contains(&en(keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR)),
                "{body}"
            );
        }
        assert_eq!(fixture.handle().request_count(), before, "nothing sent");
        assert!(fixture.audited("web.system_conntrack", "validation_failed")?);
        Ok(())
    }

    #[tokio::test]
    async fn a_value_returns_to_the_default_after_a_confirmation() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        drop(
            fixture
                .post(
                    &option("lockout-duration"),
                    &operator,
                    &form(&[("value", "90")]),
                )
                .await?,
        );
        let page = text(fixture.get(PAGE, &operator).await?).await?;
        let reset = format!("{}/reset", option("lockout-duration"));
        assert!(
            page.contains(&format!("hx-get=\"{reset}\"")),
            "Reset is offered: {page}"
        );

        let confirmation = text(fixture.get(&reset, &operator).await?).await?;
        assert!(confirmation.contains(&en(keys::WEB_SYSTEM_OPTIONS_RESET_TEXT)));
        let before = fixture.handle().request_log().len();
        let response = fixture.post(&reset, &operator, "").await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            sent(&fixture, before, "lockout"),
            ["no ip conntrack lockout duration"]
        );
        let after = text(fixture.get(PAGE, &operator).await?).await?;
        assert!(
            !after.contains(&format!("hx-get=\"{reset}\"")),
            "nothing left to reset"
        );

        let again = fixture.post(&reset, &operator, "").await?;
        let body = text(again).await?;
        assert!(
            !body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "refused: {body}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_options_without_a_reset_have_none() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        for slug in ["cdn", "max-entries", "zram", "ppe-hardware"] {
            let dialog = fixture
                .get(&format!("{}/reset", option(slug)), &operator)
                .await?;
            assert_eq!(dialog.status(), StatusCode::NOT_FOUND, "{slug}");
        }
        let unknown = fixture.get(&option("telemetry"), &operator).await?;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn an_accelerator_engine_is_switched_on_and_off_by_its_own_dialog() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let before = fixture.handle().request_log().len();
        drop(
            fixture
                .post(
                    &option("ppe-hardware"),
                    &operator,
                    &form(&[("enabled", "on")]),
                )
                .await?,
        );
        drop(
            fixture
                .post(
                    &option("ppe-software"),
                    &operator,
                    &form(&[("enabled", "on")]),
                )
                .await?,
        );
        drop(fixture.post(&option("ppe-hardware"), &operator, "").await?);
        assert_eq!(
            sent(&fixture, before, "ppe"),
            ["ppe hardware", "ppe software", "no ppe hardware"],
            "each engine is its own line"
        );
        let text = fixture.handle().running_config_text();
        assert!(
            text.contains("ppe software") && !text.contains("ppe hardware"),
            "{text}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_no_op_is_caught_by_the_read_back() -> TestResult {
        let fixture =
            Fixture::with_faults(FaultInjection::default().silent_noop_path("parse")).await?;
        let operator = fixture.login("operator").await?;
        let response = fixture
            .post(&option("zram"), &operator, &form(&[("enabled", "on")]))
            .await?;
        let body = text(response).await?;
        assert!(!body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)), "{body}");
        assert!(fixture.audited("web.system_zram", "verification_failed")?);
        Ok(())
    }

    /// A failed configuration read is told as a read failure: no option claims the router's
    /// default, offers a change filled from it, and the mode row does not vanish silently.
    #[tokio::test]
    async fn a_failed_read_is_not_shown_as_the_router_default() -> TestResult {
        // Router detection reads the mode by `GET` and goes on without it, so the failure
        // injected on the `POST` reaches the page's own read only.
        let faults = FaultInjection::default()
            .show_requires_post("show/system/mode")
            .fail_read_matching(r#""rc":{"ip":{"conntrack""#, 100)
            .fail_read_matching(r#""rc":{"cloud""#, 100)
            .fail_read_matching("show/system/caption", 100)
            .fail_read_matching("show/system/mode", 100);
        let fixture = Fixture::with_faults(faults).await?;
        let operator = fixture.login("operator").await?;
        let failed = en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")]);
        let page = text(fixture.get(PAGE, &operator).await?).await?;
        assert!(page.contains(&failed), "{page}");
        for claimed in [
            en(keys::WEB_SYSTEM_OPTIONS_DEFAULT),
            format!("hx-get=\"{}\"", option("cdn")),
            format!("hx-get=\"{}\"", option("max-entries")),
        ] {
            assert!(!page.contains(&claimed), "claims {claimed}: {page}");
        }
        for slug in ["cdn", "max-entries"] {
            let answer = text(fixture.get(&option(slug), &operator).await?).await?;
            assert!(answer.contains(&failed), "{slug}: {answer}");
            assert!(!answer.contains("<form"), "{slug}: {answer}");
        }
        Ok(())
    }

    /// The operating mode's read failing on its own is still said: no other failure on the
    /// page carries the notice for it.
    #[tokio::test]
    async fn a_failed_operating_mode_read_alone_is_told() -> TestResult {
        let faults = FaultInjection::default()
            .show_requires_post("show/system/mode")
            .fail_read_matching("show/system/mode", 100);
        let fixture = Fixture::with_faults(faults).await?;
        let operator = fixture.login("operator").await?;
        let failed = en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")]);

        let page = text(fixture.get(PAGE, &operator).await?).await?;

        assert!(page.contains(&failed), "{page}");
        Ok(())
    }
}
