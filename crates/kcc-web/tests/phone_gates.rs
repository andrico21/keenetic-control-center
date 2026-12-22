//! Telephony on the Web, the gates: an unlisted item is 404 and sends nothing, the call history
//! clear needs the router's name, a viewer is refused every route, and a refused line of an added
//! SIP line leaves none.

#[path = "phone_pages/helpers.rs"]
mod helpers;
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
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use std::process;

    use axum::http::StatusCode;
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FaultInjection, leak::contains_secret};

    use crate::{
        helpers::{faulted, fixture, running},
        support::{
            asked::commands_since,
            outcome::TestResult,
            page::{form, text},
        },
    };

    /// Clearing the call history asks first and sends nothing, then runs once confirmed with the
    /// router's name.
    #[tokio::test]
    async fn the_history_clear_asks_for_the_router_name_first() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();

        let asked = fixture
            .post(
                "/ui/r/home/nvox/history-clear?page=history",
                &admin,
                &form(&[]),
            )
            .await?;
        let sent = commands_since(&fixture, before);
        let ran = fixture
            .post(
                "/ui/r/home/nvox/history-clear?page=history",
                &admin,
                &form(&[("confirm", "yes"), ("confirm_name", "home")]),
            )
            .await?;
        let after = commands_since(&fixture, before);

        assert_eq!(asked.status(), StatusCode::OK);
        assert_eq!(
            sent,
            Vec::<String>::new(),
            "nothing was sent before the confirmation"
        );
        assert_eq!(ran.status(), StatusCode::OK);
        assert!(
            after.iter().any(|line| line == "nvox call-history clear"),
            "{after:?}"
        );
        Ok(())
    }

    /// A viewer is refused every route that changes something, and nothing reaches the router.
    #[tokio::test]
    async fn a_viewer_is_refused_every_change() -> TestResult {
        let fixture = fixture().await?;
        let viewer = fixture.login("viewer").await?;
        let before = fixture.handle().request_log().len();

        for path in [
            "/ui/r/home/nvox/set?key=sip.login&item=line-1&page=lines",
            "/ui/r/home/nvox/reset?key=sip.login&item=line-1&page=lines",
            "/ui/r/home/nvox/line-add",
            "/ui/r/home/nvox/line-remove?item=line-1",
            "/ui/r/home/nvox/history-clear",
            "/ui/r/home/nvox/filter-add?key=blacklist&item=line-1&page=lines",
            "/ui/r/home/nvox/filter-edit?key=blacklist&item=line-1&number=%2B1&page=lines",
            "/ui/r/home/nvox/filter-remove?key=blacklist&item=line-1&number=%2B1&page=lines",
        ] {
            let dialog = fixture.get(path, &viewer).await?;
            let posted = fixture
                .post(path, &viewer, &form(&[("confirm", "yes"), ("v1", "x")]))
                .await?;
            assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "{path}");
            assert_eq!(posted.status(), StatusCode::FORBIDDEN, "{path}");
        }
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
        Ok(())
    }

    /// A refused line of an added SIP line leaves none: the dialog says the line was created and
    /// removed again, and the router lists no line of it.
    #[tokio::test]
    async fn a_refused_line_of_an_added_sip_line_leaves_none_and_the_page_says_so() -> TestResult {
        let said = tr_named(Locale::En, keys::DOMAINS_NVOX_LINE_REMOVED, "line-9");
        let fixture = faulted(FaultInjection::default().fail_parse_matching(" login ", 1)).await?;
        let admin = fixture.login("admin").await?;
        let password = format!("pw-{}-web", process::id());

        let answered = fixture
            .post(
                "/ui/r/home/nvox/line-add?page=lines",
                &admin,
                &form(&[
                    ("id", "line-9"),
                    ("login", "user-9"),
                    ("domain", "sip-9.example.invalid"),
                    ("secret", password.as_str()),
                    ("secret_again", password.as_str()),
                    ("confirm", "yes"),
                ]),
            )
            .await?;

        let body = text(answered).await?;
        assert!(body.contains(&said), "{body}");
        assert!(!contains_secret(&body, &password));
        assert_eq!(running(&fixture, "nvox sip line-9")?, Vec::<String>::new());
        Ok(())
    }

    /// A line added without the enable choice stays disabled: the running configuration keeps its
    /// `disable` line.
    #[tokio::test]
    async fn a_line_added_without_the_enable_choice_stays_disabled() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let password = format!("pw-{}-off", process::id());

        let answered = fixture
            .post(
                "/ui/r/home/nvox/line-add?page=lines",
                &admin,
                &form(&[
                    ("id", "line-9"),
                    ("login", "user-9"),
                    ("domain", "sip-9.example.invalid"),
                    ("secret", password.as_str()),
                    ("secret_again", password.as_str()),
                    ("confirm", "yes"),
                ]),
            )
            .await?;

        assert_eq!(answered.status(), StatusCode::OK);
        let held = running(&fixture, "nvox sip line-9")?;
        assert!(
            held.iter().any(|line| line == "nvox sip line-9 disable"),
            "{held:?}"
        );
        assert!(
            held.iter()
                .any(|line| line == "nvox sip line-9 login user-9"),
            "{held:?}"
        );
        Ok(())
    }

    /// The history clear is gated by the destructive permission.
    ///
    /// A role with `Write` and no `Destructive` is refused both the dialog and the run and sends
    /// nothing, while a role with `Destructive` and no `Write` is let through.
    #[tokio::test]
    async fn the_history_clear_is_gated_by_the_destructive_permission() -> TestResult {
        let fixture = fixture().await?;
        let writer = fixture.login("writer").await?;
        let destructive = fixture.login("rawdes").await?;
        let path = "/ui/r/home/nvox/history-clear?page=history";
        let before = fixture.handle().request_log().len();

        let dialog = fixture.get(path, &writer).await?;
        let posted = fixture
            .post(
                path,
                &writer,
                &form(&[("confirm", "yes"), ("confirm_name", "home")]),
            )
            .await?;
        let refused_sent = commands_since(&fixture, before);
        let allowed = fixture.get(path, &destructive).await?;

        assert_eq!(dialog.status(), StatusCode::FORBIDDEN);
        assert_eq!(posted.status(), StatusCode::FORBIDDEN);
        assert_eq!(refused_sent, Vec::<String>::new());
        assert_eq!(allowed.status(), StatusCode::OK);
        Ok(())
    }
}
