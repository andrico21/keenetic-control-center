//! The Permissions page: a row is set for a listed folder and user and removed with the user's
//! name typed back.

use axum::http::StatusCode;

use super::files::heard;
use crate::support::{
    outcome::TestResult,
    page::{form, text},
    web::Fixture,
};

/// The permissions page.
const ACCESS: &str = "/ui/r/home/system/storage/access";

/// A permission row is set for a listed folder and user and removed with the user's name
/// typed back; a viewer is refused.
#[tokio::test]
async fn a_permission_row_is_set_and_removed() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("user user-1"));
    let viewer = fixture.login("viewer").await?;
    let denied = fixture
        .post(
            &format!("{ACCESS}/set"),
            &viewer,
            &form(&[
                ("directory", "Media0:/docs"),
                ("user", "user-1"),
                ("mode", "read"),
            ]),
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let operator = fixture.login("operator").await?;
    let unknown = fixture
        .post(
            &format!("{ACCESS}/set"),
            &operator,
            &form(&[
                ("directory", "Media0:/docs"),
                ("user", "user-9"),
                ("mode", "read"),
            ]),
        )
        .await?;
    assert_ne!(unknown.status(), StatusCode::OK);
    assert_eq!(heard(&fixture), Vec::<String>::new());
    let set = fixture
        .post(
            &format!("{ACCESS}/set"),
            &operator,
            &form(&[
                ("directory", "Media0:/docs"),
                ("user", "user-1"),
                ("mode", "read/write"),
            ]),
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    let page = text(fixture.get(ACCESS, &operator).await?).await?;
    assert!(
        page.contains("Media0:/docs") && page.contains("user-1"),
        "{page}"
    );
    let removed = fixture
        .post(
            &format!("{ACCESS}/remove?directory=Media0%3A%2Fdocs&user=user-1"),
            &operator,
            &form(&[
                ("object", "user-1"),
                ("confirm_name", "user-1"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    assert_eq!(
        heard(&fixture),
        [
            "access Media0:/docs user-1 read/write",
            "no access Media0:/docs user-1"
        ]
    );
    Ok(())
}
