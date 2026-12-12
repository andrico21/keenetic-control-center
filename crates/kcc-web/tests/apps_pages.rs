//! File sharing and media on the Web: the page lists what the router holds and says which
//! applications it lacks, a change opens a dialog and runs through the `applications` domain, a
//! change that opens files to more of the network asks for the management confirmation first, a
//! removal of an item the router does not list is 404 and sends nothing, a hostile value is
//! refused unsent and a viewer is refused every route.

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
#[path = "apps_pages/changes.rs"]
mod changes;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "apps_pages/direction.rs"]
mod direction;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_testkit::{
        FakeRouter,
        model::{Firmware, Model, Profile},
    };
    use serde_json::json;

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{form, text},
        web::Fixture,
    };

    /// A web fixture whose router `home` is a KN-3810 (it has every application) listing the
    /// printer `printer-1`.
    pub(crate) async fn media() -> TestResult<Fixture> {
        let fake = FakeRouter::builder(Profile::new(Model::Kn3810, Firmware::V5_1)?)
            .show_fixture("printers", json!({"printer-1": {"id": "printer-1"}}))
            .build()?;
        Fixture::with_router(fake).await
    }

    /// The lines of the running configuration that begin with `prefix`, trimmed.
    pub(crate) fn running(fixture: &Fixture, prefix: &str) -> Vec<String> {
        fixture
            .handle()
            .running_config_text()
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(prefix))
            .map(str::to_owned)
            .collect()
    }

    /// The page renders every section and offers each change to an administrator: it lists a
    /// share, a directory, a printer and the users that may use file sharing, and never a
    /// password.
    #[tokio::test]
    async fn the_page_lists_what_the_router_holds_and_offers_the_changes() -> TestResult {
        let fixture = media().await?;
        let secret = format!("pw-{}", 7_u8 * 6);
        for line in [
            "cifs automount",
            "cifs share docs volume-1:/docs",
            "dlna directory volume-1:/video",
            "dlna port 8200",
            "torrent peer-port 51413",
            "printer printer-1 bidirectional",
            "user user-1",
            "user user-1 tag cifs",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        assert!(
            fixture
                .handle()
                .configure(&format!("user user-1 password plain {secret}"))
        );
        let admin = fixture.login("admin").await?;

        let page = text(fixture.get("/ui/r/home/apps", &admin).await?).await?;

        assert!(page.contains("id=\"apps-region\""), "{page}");
        for wanted in [
            "docs",
            "volume-1:/docs",
            "volume-1:/video",
            "8200",
            "printer-1",
            "user-1",
            "/ui/r/home/apps/share-add",
            "/ui/r/home/apps/share-remove?label=docs",
            "/ui/r/home/apps/directory-add",
            "/ui/r/home/apps/service?app=cifs&#38;on=1",
            "/ui/r/home/apps/setting?setting=dlna-port",
            "/ui/r/home/apps/setting-reset?setting=dlna-port",
            "/ui/r/home/apps/switch?switch=cifs-automount&#38;on=0",
        ] {
            assert!(page.contains(wanted), "{wanted}: {page}");
        }
        assert!(!page.contains(&secret), "{page}");
        assert!(
            page.contains("/ui/r/home/apps/setting?setting=torrent-peer-port")
                && !page.contains("setting-reset?setting=torrent-peer-port"),
            "the catalog has no default to return the torrent port to: {page}"
        );
        Ok(())
    }

    /// A router that lacks an application says so in that application's section: the KN-1811 on
    /// 5.1 has no DLNA server, torrent client or udpxy.
    #[tokio::test]
    async fn an_application_the_router_lacks_says_so() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;

        let page = text(fixture.get("/ui/r/home/apps", &admin).await?).await?;

        let missing = tr(Locale::En, keys::WEB_APPS_MISSING, None);
        assert_eq!(page.matches(&missing).count(), 3, "{page}");
        assert!(!page.contains("/ui/r/home/apps/directory-add"), "{page}");
        Ok(())
    }

    /// A share is added through its dialog and removed by the label the router lists; a hostile
    /// label or place is refused and sends nothing, and a label in another letter case is 404.
    #[tokio::test]
    async fn a_share_is_added_and_removed_through_its_dialog() -> TestResult {
        let fixture = media().await?;
        let admin = fixture.login("admin").await?;

        let dialog = fixture.get("/ui/r/home/apps/share-add", &admin).await?;
        let added = fixture
            .post(
                "/ui/r/home/apps/share-add",
                &admin,
                &form(&[
                    ("label", "docs"),
                    ("mount", "volume-1:/docs"),
                    ("description", "My documents"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        assert_eq!(dialog.status(), StatusCode::OK);
        assert_eq!(added.status(), StatusCode::OK);
        let answer = text(added).await?;
        assert!(
            answer.contains("id=\"apps-region\"") && answer.contains("hx-swap-oob=\"true\""),
            "{answer}"
        );
        assert_eq!(
            running(&fixture, "share docs"),
            ["share docs volume-1:/docs \"My documents\""]
        );

        let before = fixture.handle().request_log().len();
        for values in [
            [("label", "a;b"), ("mount", "volume-1:/x")],
            [("label", "up"), ("mount", "volume-1:/../x")],
            [("label", ""), ("mount", "volume-1:/x")],
            [("label", "ok"), ("mount", "volume-1")],
        ] {
            let mut all = values.to_vec();
            all.push(("confirm", "yes"));
            let refused = fixture
                .post("/ui/r/home/apps/share-add", &admin, &form(&all))
                .await?;
            assert_ne!(
                refused.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{values:?}"
            );
            assert_ne!(refused.status(), StatusCode::NOT_FOUND, "{values:?}");
        }
        let case = fixture
            .post(
                "/ui/r/home/apps/share-remove?label=Docs",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(case.status(), StatusCode::NOT_FOUND);
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

        let removed = fixture
            .post(
                "/ui/r/home/apps/share-remove?label=docs",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(removed.status(), StatusCode::OK);
        assert_eq!(running(&fixture, "share"), Vec::<String>::new());
        Ok(())
    }

    /// A service and an option that exposes files are management changes: the first answer asks
    /// for the confirmation and sends nothing, the confirmed one runs; an ordinary option needs
    /// only its button.
    #[tokio::test]
    async fn what_opens_files_to_more_of_the_network_asks_for_the_management_confirmation()
    -> TestResult {
        let fixture = media().await?;
        let admin = fixture.login("admin").await?;

        for (path, line) in [
            ("/ui/r/home/apps/service?app=cifs&on=1", "service cifs"),
            (
                "/ui/r/home/apps/switch?switch=cifs-permissive&on=1",
                "permissive",
            ),
        ] {
            let before = fixture.handle().request_log().len();
            let asked = fixture.post(path, &admin, &form(&[])).await?;
            let sent = commands_since(&fixture, before);
            let ran = fixture
                .post(path, &admin, &form(&[("confirm", "yes")]))
                .await?;

            assert_eq!(asked.status(), StatusCode::OK, "{path}");
            assert_eq!(
                sent,
                Vec::<String>::new(),
                "{path}: nothing before the confirmation"
            );
            assert_eq!(ran.status(), StatusCode::OK, "{path}");
            assert!(
                running(&fixture, line).contains(&line.to_owned()),
                "{path}: {:?}",
                fixture.handle().running_config_text()
            );
        }
        let ordinary = fixture
            .post(
                "/ui/r/home/apps/switch?switch=cifs-map-hidden&on=1",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(ordinary.status(), StatusCode::OK);
        assert_eq!(running(&fixture, "map-hidden"), ["map-hidden"]);
        Ok(())
    }
}
