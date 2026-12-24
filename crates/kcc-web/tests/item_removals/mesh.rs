//! Removing a mesh member on the Web: destructive, so the router name is typed back; a member
//! the router does not list is 404.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::{keys, locale::Locale};

    use crate::{
        kinds::{sent, typed},
        support::{
            outcome::TestResult,
            page::{said, text},
            web::Fixture,
        },
    };

    /// The removal of the member `member-49-a`.
    const REMOVE: &str = "/ui/r/home/mesh/action?name=member-49-a&do=remove";

    /// Todo 49: the page offers Remove to an administrator only; a member is removed once the
    /// router name is typed, by one line naming it, and the other stays.
    #[tokio::test]
    async fn a_mesh_member_is_removed_once_the_router_name_is_typed() -> TestResult {
        let fixture = Fixture::new().await?;
        for line in ["mws acquire member-49-a", "mws acquire member-49-b"] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let operator = fixture.login("operator").await?;
        let admin = fixture.login("admin").await?;
        let before = sent(fixture.handle());

        let offered = text(fixture.get("/ui/r/home/mesh", &admin).await?).await?;
        let withheld = text(fixture.get("/ui/r/home/mesh", &operator).await?).await?;
        assert!(
            offered.contains("name=member-49-a&#38;do=remove"),
            "{offered}"
        );
        assert!(!withheld.contains("do=remove"), "{withheld}");
        let forbidden = fixture.post(REMOVE, &operator, "").await?;
        let asked = text(fixture.post(REMOVE, &admin, "").await?).await?;
        let unlisted = fixture
            .post(
                "/ui/r/home/mesh/action?name=member-49-z&do=remove",
                &admin,
                &typed("home", "home"),
            )
            .await?;

        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(asked.contains("confirm_name"), "{asked}");
        assert_eq!(unlisted.status(), StatusCode::NOT_FOUND);
        assert_eq!(sent(fixture.handle()), before, "nothing sent");

        let removed = text(fixture.post(REMOVE, &admin, &typed("home", "home")).await?).await?;

        assert!(
            removed.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
            "{removed}"
        );
        let new = sent(fixture.handle()).split_off(before.len());
        assert_eq!(new, ["no mws member \"member-49-a\""]);
        Ok(())
    }
}
