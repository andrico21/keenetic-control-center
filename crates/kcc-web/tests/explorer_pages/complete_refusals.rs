//! Command completion refuses before it asks a router: without the Read permission,
//! without the CSRF token and for a line it cannot complete (todo 41).

use axum::http::StatusCode;
use kcc_app::permissions::{Permission, Role};
use kcc_testkit::{FakeRouter, model::Profile};

use crate::support::{
    build::Setup,
    outcome::TestResult,
    page::form,
    web::{Fixture, ROUTER},
};

/// The completion endpoint of the router `home`.
const ENDPOINT: &str = "/ui/r/home/explorer/complete";

/// The Read permission on the router decides before any router request: a role without
/// it, an account the router is not in scope for and a post without the CSRF token are
/// refused and send nothing.
#[tokio::test]
async fn read_permission_and_csrf_are_checked_before_any_router_request() -> TestResult {
    let mut setup = Setup::default();
    setup.accounts.push(("blind", "blind", None));
    setup.roles.push(Role::new(
        "blind".to_owned(),
        [Permission::Write],
        vec!["*".to_owned()],
    ));
    setup.routers = vec![(
        ROUTER,
        FakeRouter::builder(Profile::default())
            .reached_directly()
            .build()?,
    )];
    let fixture = setup.build().await?;
    let before = fixture.handle().request_count();
    for account in ["blind", "outsider"] {
        let browser = fixture.login(account).await?;
        let response = fixture
            .post(ENDPOINT, &browser, &form(&[("line", "show ")]))
            .await?;
        assert!(
            matches!(
                response.status(),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "{account}: {}",
            response.status()
        );
    }
    let viewer = fixture.login("viewer").await?;
    let unsigned = fixture
        .post_without_token(ENDPOINT, &viewer, &form(&[("line", "show ")]))
        .await?;
    assert_eq!(unsigned.status(), StatusCode::FORBIDDEN, "CSRF");
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "no refused request reached the router"
    );
    Ok(())
}

/// A line that cannot be completed is refused without a body, and the router hears
/// nothing.
#[tokio::test]
async fn an_unusable_line_is_refused_before_any_router_request() -> TestResult {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("viewer").await?;
    let before = fixture.handle().request_count();
    for line in ["a".repeat(1025), "show\u{7}".to_owned()] {
        let response = fixture
            .post(ENDPOINT, &browser, &form(&[("line", &line)]))
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "an unusable line is refused"
        );
    }
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "the router heard nothing"
    );
    Ok(())
}
