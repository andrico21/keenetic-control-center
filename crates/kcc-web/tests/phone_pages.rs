//! Telephony on the Web: the phone station, phone lines and call history pages list what the
//! router holds, a change opens a dialog and runs through the `nvox` domain, and a SIP line is added
//! with a password that is shown nowhere afterwards.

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
    use kcc_testkit::leak::contains_secret;

    use crate::{
        helpers::{fixture, running},
        support::{
            asked::commands_since,
            outcome::TestResult,
            page::{form, text},
        },
    };

    /// The pages list the lines, ports and options the router holds, offer the changes, and the
    /// history page shows one bounded page of calls.
    #[tokio::test]
    async fn the_pages_list_what_the_router_holds_and_offer_the_changes() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;

        let station = text(fixture.get("/ui/r/home/phone", &admin).await?).await?;
        let lines = text(fixture.get("/ui/r/home/phone/lines", &admin).await?).await?;
        let history = text(fixture.get("/ui/r/home/phone/history", &admin).await?).await?;

        assert!(
            station.contains("id=\"phone-region\"") && station.contains("handset-poll-interval"),
            "{station}"
        );
        assert!(
            lines.contains("line-1") && lines.contains("user-1"),
            "{lines}"
        );
        assert!(
            lines.contains("/ui/r/home/nvox/line-add")
                && lines.contains("/ui/r/home/nvox/line-remove?"),
            "{lines}"
        );
        assert!(
            lines.contains("/ui/r/home/nvox/set?key=sip.login&amp;page=lines&amp;item=line-1")
                || lines.contains("key=sip.login"),
            "{lines}"
        );
        assert!(history.contains("id=\"phone-history\""), "{history}");
        assert_eq!(
            history.matches("planted-number-").count(),
            25,
            "one page of 25"
        );
        assert!(history.contains("/ui/r/home/phone/history?"), "a next page");
        assert!(
            history.contains("/ui/r/home/nvox/history-clear"),
            "{history}"
        );
        Ok(())
    }

    /// An option is changed through its dialog and read back into the region; an unlisted item is
    /// 404, a hostile value is refused, and neither sends a line.
    #[tokio::test]
    async fn an_option_is_changed_through_its_dialog() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let path = "/ui/r/home/nvox/set?key=sip.login&item=line-1&page=lines";

        let dialog = fixture.get(path, &admin).await?;
        let applied = fixture
            .post(path, &admin, &form(&[("v1", "user-9"), ("confirm", "yes")]))
            .await?;
        let before = fixture.handle().request_log().len();
        let unlisted = fixture
            .post(
                "/ui/r/home/nvox/set?key=sip.login&item=line-9&page=lines",
                &admin,
                &form(&[("v1", "x"), ("confirm", "yes")]),
            )
            .await?;
        let hostile = fixture
            .post(
                path,
                &admin,
                &form(&[("v1", "a;reboot"), ("confirm", "yes")]),
            )
            .await?;
        let sent = commands_since(&fixture, before);

        assert_eq!(dialog.status(), StatusCode::OK);
        assert_eq!(applied.status(), StatusCode::OK);
        let answer = text(applied).await?;
        assert!(
            answer.contains("id=\"phone-region\"") && answer.contains("hx-swap-oob=\"true\""),
            "{answer}"
        );
        assert_eq!(
            running(&fixture, "nvox sip line-1 login")?,
            ["nvox sip line-1 login user-9"]
        );
        assert_eq!(unlisted.status(), StatusCode::NOT_FOUND);
        assert_ne!(hostile.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(sent, Vec::<String>::new());
        Ok(())
    }

    /// A SIP line is added through its dialog and removed; the password reaches the router only:
    /// not the answer, the page or the running configuration, and a mismatch is refused.
    #[tokio::test]
    async fn a_sip_line_is_added_and_removed_and_its_password_is_shown_nowhere() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let password = format!("pw-{}-web", process::id());
        let values = [
            ("id", "line-9"),
            ("login", "user-9"),
            ("domain", "sip-9.example.invalid"),
            ("enable", "on"),
            ("confirm", "yes"),
        ];
        let mut typed = values.to_vec();
        typed.extend([
            ("secret", password.as_str()),
            ("secret_again", password.as_str()),
        ]);
        let mut different = values.to_vec();
        different.extend([("secret", password.as_str()), ("secret_again", "other")]);
        let before = fixture.handle().request_log().len();

        let mismatch = fixture
            .post(
                "/ui/r/home/nvox/line-add?page=lines",
                &admin,
                &form(&different),
            )
            .await?;
        let refused = commands_since(&fixture, before);
        let added = fixture
            .post("/ui/r/home/nvox/line-add?page=lines", &admin, &form(&typed))
            .await?;
        let answer = text(added).await?;
        let page = text(fixture.get("/ui/r/home/phone/lines", &admin).await?).await?;
        let removed = fixture
            .post(
                "/ui/r/home/nvox/line-remove?item=line-9&page=lines",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        let missing = fixture
            .post(
                "/ui/r/home/nvox/line-remove?item=line-9&page=lines",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;

        assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused, Vec::<String>::new());
        assert!(page.contains("line-9") && page.contains("Set"), "{page}");
        for sink in [answer, page, fixture.handle().running_config_text()] {
            assert!(!contains_secret(&sink, &password));
        }
        assert_eq!(removed.status(), StatusCode::OK);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(running(&fixture, "nvox sip line-9")?, Vec::<String>::new());
        Ok(())
    }
}
