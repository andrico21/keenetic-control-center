//! The security page (`/system/security`) against a fake router reporting KeeneticOS 5.2.2:
//! the lockout policies (a management change that asks first), the backup password (a secret
//! that no page or audit entry holds), the image and the destructive commit.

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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::json;

    use crate::support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::{en, form, text},
        web::Fixture,
    };

    /// The router pages over a KN-1811 reporting KeeneticOS 5.2.2.
    async fn on_5_2() -> TestResult<Fixture> {
        Fixture::with_router(
            FakeRouter::builder(Profile::default())
                .firmware("5.2.2", "5.02.C.2.0-0")
                .reached_directly()
                .build()?,
        )
        .await
    }

    /// A credential built at run time.
    fn password() -> String {
        format!("bk{}z{}", 7_u16.pow(3), 11_u16.pow(2))
    }

    /// How many commands the router heard that contain `word`.
    fn heard(fixture: &Fixture, word: &str) -> usize {
        commands_since(fixture, 0)
            .iter()
            .filter(|line| line.contains(word))
            .count()
    }

    /// The router's own page shows four brute-force counters and the state of the protection
    /// against connection floods; so does this one, with the numbers the router answers.
    #[tokio::test]
    async fn the_page_shows_every_counter_and_the_connection_protection_state() -> TestResult {
        let fixture = Fixture::with_router(
            FakeRouter::builder(Profile::default())
                .firmware("5.2.2", "5.02.C.2.0-0")
                .show_fixture(
                    "ip/http/lockout-policy",
                    json!({"current-blocked": 7101_u16, "current-quarantine": 7102_u16,
                        "total-blocked": 7103_u16, "total-blocked-per-hour": 7104_u16}),
                )
                .show_fixture(
                    "ip/conntrack/lockout",
                    json!({"active": true, "enabled": true, "max-size": 7200_u16, "time-left": 7201_u16,
                        "usage": {"public-count": 7202_u16, "private-count": 7203_u16,
                            "total-count": 7204_u16}}),
                )
                .reached_directly()
                .build()?,
        )
        .await?;
        let admin = fixture.login("admin").await?;
        let page = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        let tight: String = page.split_whitespace().collect();
        assert!(
            tight.contains("<td>7101</td><td>7104</td><td>7102</td><td>7103</td>"),
            "blocked now, per hour, tracked, in total, in that order"
        );
        for (label, value) in [
            (keys::WEB_SYSTEM_SECURITY_TIME_LEFT, "7201"),
            (keys::WEB_SYSTEM_SECURITY_PUBLIC, "7202"),
            (keys::WEB_SYSTEM_SECURITY_PRIVATE, "7203"),
            (keys::WEB_SYSTEM_SECURITY_TOTAL, "7204"),
            (keys::WEB_SYSTEM_SECURITY_TABLE_SIZE, "7200"),
        ] {
            let row = page
                .split(&format!(">{}</dt>", en(label)))
                .nth(1)
                .and_then(|rest| rest.split("</dd>").next())
                .unwrap_or_default();
            assert!(row.ends_with(value), "the {value} row shows {row}");
        }
        assert!(page.contains("id=\"security-connections\""));
        assert!(
            page.contains("href=\"/ui/r/home/system/general\""),
            "the settings are changed on the general page"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_page_lists_every_service_and_a_change_asks_first() -> TestResult {
        let fixture = on_5_2().await?;
        let admin = fixture.login("admin").await?;
        let page = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        for shown in [
            en(keys::WEB_SYSTEM_SECURITY_TITLE),
            en(keys::WEB_SYSTEM_SECURITY_SERVICE_HTTP),
            en(keys::WEB_SYSTEM_SECURITY_SERVICE_VPN),
            en(keys::WEB_SYSTEM_SECURITY_BACKUP_NOT_SET),
            "hx-get=\"/ui/r/home/system/security/lockout?service=http\"".to_owned(),
        ] {
            assert!(page.contains(&shown), "misses {shown}");
        }
        assert!(
            !page.contains("lockout/reset?service=http"),
            "no policy, nothing to reset"
        );

        let lockout = "/ui/r/home/system/security/lockout";
        let pairs = [
            ("service", "http"),
            ("threshold", "5"),
            ("duration", "30"),
            ("observation_window", "2"),
        ];
        drop(asks_first(&fixture, &admin, (lockout, &pairs)).await?);
        runs_in_timer(&fixture, &admin, (lockout, &pairs), "router").await?;
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("ip http lockout-policy 5 30 2"),
            "the router has the policy"
        );
        let shown = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        assert!(shown.contains("lockout/reset?service=http"));

        let reset = format!("{lockout}/reset?service=http");
        drop(asks_first(&fixture, &admin, (&reset, &[])).await?);
        runs_in_timer(&fixture, &admin, (&reset, &[]), "router").await?;
        assert_eq!(
            commands_since(&fixture, 0)
                .iter()
                .rfind(|line| line.contains("lockout-policy"))
                .map(String::as_str),
            Some("ip http lockout-policy 0"),
            "the reset is the manual's return to the default, not the `no` form"
        );
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("lockout-policy"),
            "the only policy is gone"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_number_outside_its_bound_comes_back_in_the_dialog_and_sends_nothing() -> TestResult {
        let fixture = on_5_2().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();
        for (threshold, duration) in [
            ("0", "30"),
            ("5", "x"),
            ("21", "30"),
            ("3", "30"),
            ("5", "61"),
        ] {
            let response = fixture
                .post(
                    "/ui/r/home/system/security/lockout",
                    &admin,
                    &form(&[
                        ("service", "ssh"),
                        ("threshold", threshold),
                        ("duration", duration),
                        ("observation_window", "2"),
                        ("confirm", "yes"),
                    ]),
                )
                .await?;
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{threshold} {duration}"
            );
        }
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "nothing reached the router"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_viewer_sees_no_control_and_is_refused() -> TestResult {
        let fixture = on_5_2().await?;
        let viewer = fixture.login("viewer").await?;
        let page = text(fixture.get("/ui/r/home/system/security", &viewer).await?).await?;
        assert!(!page.contains("hx-get=\"/ui/r/home/system/security/lockout"));
        let refused = fixture
            .post(
                "/ui/r/home/system/security/lockout",
                &viewer,
                &form(&[
                    ("service", "http"),
                    ("threshold", "5"),
                    ("duration", "30"),
                    ("observation_window", "2"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(heard(&fixture, "lockout-policy"), 0);
        Ok(())
    }

    #[tokio::test]
    async fn the_backup_password_is_set_once_and_never_shown() -> TestResult {
        let fixture = on_5_2().await?;
        let admin = fixture.login("admin").await?;
        let secret = password();
        let set = "/ui/r/home/system/security/backup/password";
        let response = fixture
            .post(
                set,
                &admin,
                &form(&[("secret", &secret), ("secret_again", &secret)]),
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = text(response).await?;
        assert!(!body.contains(&secret), "the answer holds the password");
        let page = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        assert!(page.contains(&en(keys::WEB_SYSTEM_SECURITY_BACKUP_SET)));
        assert!(!page.contains(&secret), "the page holds the password");
        let audit = format!("{:?}", fixture.audit()?);
        assert!(
            !audit.contains(&secret),
            "an audit entry holds the password"
        );

        let stored = fixture.handle().running_config_text();
        let other = format!("{secret}x");
        let again = fixture
            .post(
                set,
                &admin,
                &form(&[("secret", &other), ("secret_again", &other)]),
            )
            .await?;
        assert_ne!(again.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            fixture.handle().running_config_text(),
            stored,
            "a second password is refused before it is sent"
        );

        let mismatch = fixture
            .post(
                set,
                &admin,
                &form(&[("secret", &secret), ("secret_again", "other-value-1")]),
            )
            .await?;
        assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let clear = format!("{set}/clear");
        drop(fixture.post(&clear, &admin, "").await?);
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("system backup password"),
            "the password is cleared"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_image_needs_a_password_and_a_new_name() -> TestResult {
        let fixture = on_5_2().await?;
        let admin = fixture.login("admin").await?;
        let image = "/ui/r/home/system/security/backup/image";
        let target = form(&[("path", "Media0:/backup.bin")]);
        drop(fixture.post(image, &admin, &target).await?);
        assert_eq!(
            heard(&fixture, "copy flash:/backup"),
            0,
            "no password, no copy"
        );

        assert!(fixture.handle().configure("system backup password set abc"));
        let created = fixture.post(image, &admin, &target).await?;
        assert_eq!(created.status(), StatusCode::OK);
        assert!(fixture.handle().file_listed("Media0:/backup.bin"));
        assert_eq!(heard(&fixture, "copy flash:/backup"), 1);

        drop(fixture.post(image, &admin, &target).await?);
        assert_eq!(
            heard(&fixture, "copy flash:/backup"),
            1,
            "a listed name is refused before it is sent"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_restored_backup_is_discarded_or_applied_after_its_confirmation() -> TestResult {
        let fixture = on_5_2().await?;
        let admin = fixture.login("admin").await?;
        let page = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        assert!(
            !page.contains("backup/commit"),
            "nothing restored, nothing to apply"
        );
        fixture.handle().restore_backup("RESTORED");
        let restored_page = text(fixture.get("/ui/r/home/system/security", &admin).await?).await?;
        assert!(
            restored_page.contains("backup/commit") && restored_page.contains("backup/discard")
        );

        let commit = "/ui/r/home/system/security/backup/commit";
        let before = fixture.handle().request_log().len();
        drop(fixture.post(commit, &admin, "").await?);
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "the router name is asked for first"
        );
        let wrong = fixture
            .post(
                commit,
                &admin,
                &form(&[("confirm", "yes"), ("confirm_name", "other")]),
            )
            .await?;
        assert_ne!(wrong.status(), StatusCode::NO_CONTENT);
        assert_eq!(heard(&fixture, "system backup commit"), 0);

        let applied = fixture
            .post(
                commit,
                &admin,
                &form(&[("confirm", "yes"), ("confirm_name", "home")]),
            )
            .await?;
        assert_eq!(applied.status(), StatusCode::OK);
        assert_eq!(heard(&fixture, "system backup commit"), 1);
        Ok(())
    }
}
