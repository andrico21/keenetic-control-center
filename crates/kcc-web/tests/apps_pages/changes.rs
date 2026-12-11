//! The settings of the page, and the refusal of a viewer.
//!
//! A value is set through its dialog and returned to the router's default, a value the setting
//! does not take is refused unsent, and a viewer is refused every change route.

use axum::http::StatusCode;

use crate::{
    support::{asked::commands_since, outcome::TestResult, page::form},
    tests::{media, running},
};

/// A value is set through its dialog and returned to the router's default.
///
/// A value the setting does not take is refused unsent, and a remote control opened to the
/// Internet asks for the management confirmation.
#[tokio::test]
async fn a_setting_is_set_through_its_dialog_and_returned_to_its_default() -> TestResult {
    let fixture = media().await?;
    let admin = fixture.login("admin").await?;
    let dialog = fixture
        .get("/ui/r/home/apps/setting?setting=dlna-port", &admin)
        .await?;
    assert_eq!(dialog.status(), StatusCode::OK);

    let set = fixture
        .post(
            "/ui/r/home/apps/setting?setting=dlna-port",
            &admin,
            &form(&[("value", "8200"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    assert_eq!(running(&fixture, "port"), ["port 8200"]);

    let before = fixture.handle().request_log().len();
    let bad = fixture
        .post(
            "/ui/r/home/apps/setting?setting=dlna-port",
            &admin,
            &form(&[("value", "70000"), ("confirm", "yes")]),
        )
        .await?;
    let unknown = fixture
        .post(
            "/ui/r/home/apps/setting?setting=dlna-colour",
            &admin,
            &form(&[("value", "1"), ("confirm", "yes")]),
        )
        .await?;
    let public = fixture
        .post(
            "/ui/r/home/apps/setting?setting=torrent-rpc-port",
            &admin,
            &form(&[("value", "8090"), ("public", "1")]),
        )
        .await?;
    assert_ne!(bad.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_ne!(unknown.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(public.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, before),
        Vec::<String>::new(),
        "no line reached the router: the values were refused and the public one asks first"
    );

    let reset = fixture
        .post(
            "/ui/r/home/apps/setting-reset?setting=dlna-port",
            &admin,
            &form(&[("confirm", "yes")]),
        )
        .await?;
    assert_eq!(reset.status(), StatusCode::OK);
    assert_eq!(running(&fixture, "port"), Vec::<String>::new());
    Ok(())
}

/// A viewer is refused every change route and nothing reaches the router.
#[tokio::test]
async fn a_viewer_is_refused_every_change() -> TestResult {
    let fixture = media().await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();

    for path in [
        "/ui/r/home/apps/service?app=cifs&on=1",
        "/ui/r/home/apps/switch?switch=cifs-automount&on=1",
        "/ui/r/home/apps/setting?setting=dlna-port",
        "/ui/r/home/apps/setting-reset?setting=dlna-port",
        "/ui/r/home/apps/share-add",
        "/ui/r/home/apps/share-remove?label=docs",
        "/ui/r/home/apps/directory-add",
        "/ui/r/home/apps/directory-remove?place=volume-1%3A%2Fvideo",
    ] {
        let dialog = fixture.get(path, &viewer).await?;
        let posted = fixture
            .post(
                path,
                &viewer,
                &form(&[("confirm", "yes"), ("label", "docs")]),
            )
            .await?;
        assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(posted.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}
