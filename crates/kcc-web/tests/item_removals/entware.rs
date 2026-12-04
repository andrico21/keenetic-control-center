//! The `Entware installation` row of the item table names the two Web routes of the guided
//! setup and of the removal, and both are protected.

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
        kinds::sent,
        support::{outcome::TestResult, web::Fixture},
    };

    /// The item table of the domain suite.
    const ITEMS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_ops.txt");

    /// Todo 36 (M-ENT-row): the table has the `Entware installation` row and its two Web routes
    /// are protected.
    ///
    /// Each refuses a post without the CSRF token (403), is no route for a `PUT` (405) and
    /// refuses a viewer holding the token (403) with nothing sent.
    #[tokio::test]
    async fn the_entware_installation_row_names_two_protected_routes() -> TestResult {
        let row = ITEMS
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("Entware installation |"))
            .ok_or("the item table has no Entware installation row")?;
        let cells: Vec<&str> = row.split(" |").map(str::trim).skip(3).take(2).collect();
        assert_eq!(
            cells,
            ["r/system/entware/setup", "r/system/entware/remove"],
            "{row}"
        );
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let viewer = fixture.login("viewer").await?;
        let before = sent(fixture.handle());

        for cell in cells {
            let path = cell.replacen("r/", "/ui/r/home/", 1);
            let forged = fixture.post_without_token(&path, &admin, "").await?;
            let put = fixture.put(&path, &admin).await?;
            let refused = fixture.post(&path, &viewer, "").await?;
            assert_eq!(forged.status(), StatusCode::FORBIDDEN, "{path}");
            assert_eq!(put.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
        }

        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        Ok(())
    }
}
