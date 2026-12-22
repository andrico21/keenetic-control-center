//! The incoming call filter on the Phone lines page: each SIP line lists the numbers it blocks and
//! admits with the buttons the role may use, a number is added, edited and removed through a dialog
//! that runs the `nvox` domain's planner, and a refused number sends nothing.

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
    use axum::http::StatusCode;

    use crate::{
        helpers::{fixture, running},
        support::{
            asked::commands_since,
            outcome::TestResult,
            page::{form, text},
        },
    };

    /// A number built at run time: no phone number is a literal of the source.
    fn number(index: u32) -> String {
        format!("+{}", 440_000_000_u32.saturating_add(index))
    }

    /// A number as the value of a query parameter.
    fn encoded(number: &str) -> String {
        number.replace('+', "%2B")
    }

    /// The page lists the numbers of a list and offers Add, Edit and Remove for them.
    #[tokio::test]
    async fn the_page_lists_the_numbers_and_offers_the_changes() -> TestResult {
        let fixture = fixture().await?;
        assert!(fixture.handle().configure(&format!(
            "nvox sip line-1 blacklist {}|{}",
            number(1),
            number(2)
        )));
        let admin = fixture.login("admin").await?;

        let page = text(fixture.get("/ui/r/home/phone/lines", &admin).await?).await?;

        for index in [1, 2] {
            assert!(page.contains(&number(index)), "{page}");
        }
        for route in ["filter-add", "filter-edit", "filter-remove"] {
            assert!(
                page.contains(&format!("/ui/r/home/nvox/{route}?key=blacklist")),
                "{route}: {page}"
            );
        }
        assert!(
            page.contains("key=whitelist"),
            "the allowed list has an Add"
        );
        Ok(())
    }

    /// A number is added, edited and removed through the dialogs, and the last removal takes the
    /// option away; the answer carries the region read back.
    #[tokio::test]
    async fn a_number_is_added_edited_and_removed_through_its_dialog() -> TestResult {
        let fixture = fixture().await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("nvox sip line-1 blacklist {}", number(1)))
        );
        let admin = fixture.login("admin").await?;
        let base = "key=blacklist&item=line-1&page=lines";
        let held = || running(&fixture, "nvox sip line-1 blacklist");
        let held_plain = || -> TestResult<Vec<String>> {
            Ok(held()?
                .into_iter()
                .map(|line| line.replace('"', ""))
                .collect())
        };

        let dialog = fixture
            .get(&format!("/ui/r/home/nvox/filter-add?{base}"), &admin)
            .await?;
        let added = fixture
            .post(
                &format!("/ui/r/home/nvox/filter-add?{base}"),
                &admin,
                &form(&[("value", &number(2)), ("confirm", "yes")]),
            )
            .await?;
        let both = held_plain()?;
        let edited = fixture
            .post(
                &format!(
                    "/ui/r/home/nvox/filter-edit?{base}&number={}",
                    encoded(&number(2))
                ),
                &admin,
                &form(&[("value", &number(3)), ("confirm", "yes")]),
            )
            .await?;
        let edited_to = held_plain()?;
        let first = fixture
            .post(
                &format!(
                    "/ui/r/home/nvox/filter-remove?{base}&number={}",
                    encoded(&number(1))
                ),
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        let sole = fixture
            .post(
                &format!(
                    "/ui/r/home/nvox/filter-remove?{base}&number={}",
                    encoded(&number(3))
                ),
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;

        assert_eq!(dialog.status(), StatusCode::OK);
        assert_eq!(added.status(), StatusCode::OK);
        let answer = text(added).await?;
        assert!(
            answer.contains("id=\"phone-region\"") && answer.contains(&number(2)),
            "{answer}"
        );
        assert_eq!(
            both,
            [format!(
                "nvox sip line-1 blacklist {}|{}",
                number(1),
                number(2)
            )]
        );
        assert_eq!(
            edited_to,
            [format!(
                "nvox sip line-1 blacklist {}|{}",
                number(1),
                number(3)
            )]
        );
        assert_eq!(edited.status(), StatusCode::OK);
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(sole.status(), StatusCode::OK);
        assert_eq!(held()?, Vec::<String>::new());
        Ok(())
    }

    /// A hostile number is refused in the dialog (422), an unlisted line, an unknown list and a
    /// case variant of a line are 404, a number the list does not hold is refused; nothing is sent.
    #[tokio::test]
    async fn a_refused_number_sends_nothing() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();
        let one = number(1);

        let hostile = fixture
            .post(
                "/ui/r/home/nvox/filter-add?key=blacklist&item=line-1&page=lines",
                &admin,
                &form(&[("value", "12;reboot"), ("confirm", "yes")]),
            )
            .await?;
        let unlisted = fixture
            .post(
                "/ui/r/home/nvox/filter-add?key=blacklist&item=line-9&page=lines",
                &admin,
                &form(&[("value", &one), ("confirm", "yes")]),
            )
            .await?;
        let case = fixture
            .post(
                "/ui/r/home/nvox/filter-add?key=blacklist&item=LINE-1&page=lines",
                &admin,
                &form(&[("value", &one), ("confirm", "yes")]),
            )
            .await?;
        let unknown = fixture
            .post(
                "/ui/r/home/nvox/filter-add?key=greylist&item=line-1&page=lines",
                &admin,
                &form(&[("value", &one), ("confirm", "yes")]),
            )
            .await?;
        let absent = fixture
            .post(
                &format!(
                    "/ui/r/home/nvox/filter-remove?key=blacklist&item=line-1&number={}&page=lines",
                    encoded(&one)
                ),
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;

        assert_eq!(hostile.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        for refused in [&unlisted, &case, &absent] {
            assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
        Ok(())
    }
}
