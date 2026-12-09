//! The refusals of the `ntce` pages: a failed profile addition says what the router holds, and a
//! viewer is refused every change route.

use axum::http::StatusCode;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::FaultInjection;

use crate::{
    support::{
        asked::commands_since,
        outcome::TestResult,
        page::{form, text},
    },
    tests::{faulted, fixture, running},
};

/// A refused line of an added profile leaves none: the dialog says the profile was created
/// and removed again, and the router lists no line of it.
#[tokio::test]
async fn a_refused_line_of_an_added_profile_leaves_none_and_the_page_says_so() -> TestResult {
    let said = tr_named(Locale::En, keys::DOMAINS_NTCE_PROFILE_REMOVED, "profile-1");
    let fixture = faulted(FaultInjection::default().fail_parse_matching("type deny", 1)).await?;
    let admin = fixture.login("admin").await?;

    let answered = fixture
        .post(
            "/ui/r/home/ntce/profile-add",
            &admin,
            &form(&[("name", "profile-1"), ("kind", "deny"), ("confirm", "yes")]),
        )
        .await?;

    let body = text(answered).await?;
    assert!(body.contains(&said), "{body}");
    assert_eq!(
        running(&fixture, "ntce filter profile"),
        Vec::<String>::new()
    );
    Ok(())
}

/// A viewer is refused every change route and nothing reaches the router.
#[tokio::test]
async fn a_viewer_is_refused_every_change() -> TestResult {
    let fixture = fixture().await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();

    for path in [
        "/ui/r/home/ntce/qos?on=1",
        "/ui/r/home/ntce/upstream",
        "/ui/r/home/ntce/profile-add",
        "/ui/r/home/ntce/assign-host",
    ] {
        let dialog = fixture.get(path, &viewer).await?;
        let posted = fixture
            .post(
                path,
                &viewer,
                &form(&[("confirm", "yes"), ("name", "profile-1")]),
            )
            .await?;
        assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(posted.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}
