//! A member's update channel on the mesh page: set and removed on its own row, and a member the
//! router does not list is never written.

use axum::http::StatusCode;

use super::mesh_settings::lines_sent;
use crate::support::{outcome::TestResult, page::text, web::Fixture};

#[tokio::test]
async fn a_member_channel_is_set_and_removed_on_its_own_row() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let set = fixture
        .post(
            "/ui/r/home/mesh/value?do=member&name=Extender0",
            &operator,
            "value=stable",
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    drop(text(set).await?);
    assert!(
        lines_sent(&fixture).contains(&"mws member Extender0 update channel stable".to_owned()),
        "{:?}",
        lines_sent(&fixture)
    );
    let ghost = fixture
        .post(
            "/ui/r/home/mesh/value?do=member&name=ghost",
            &operator,
            "value=stable",
        )
        .await?;
    drop(text(ghost).await?);
    assert!(
        !lines_sent(&fixture)
            .iter()
            .any(|line| line.contains("ghost")),
        "a member the router does not list is never written"
    );
    let removed = fixture
        .post(
            "/ui/r/home/mesh/remove?do=member&name=Extender0",
            &operator,
            "",
        )
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    drop(text(removed).await?);
    assert!(
        lines_sent(&fixture).contains(&"no mws member Extender0 update channel".to_owned()),
        "{:?}",
        lines_sent(&fixture)
    );
    Ok(())
}
