//! The keyword filter on the Web: the page lists what the router holds and offers the changes, a
//! router without the component gets a notice and no change, a change opens a dialog and runs
//! through the `ntce` domain's keyword filter planner, a removal of an item the router does not
//! list is 404 and sends nothing, a hostile name is refused unsent, a failed addition says what
//! it left, and a viewer is refused every route.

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
    use kcc_i18n::{
        bundle::{tr, tr_named},
        keys,
        locale::Locale,
    };
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::json;

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{form, text},
        web::Fixture,
    };

    /// A web fixture whose router `home` reports 5.2.2 with `components` and `faults`.
    async fn fixture(components: &str, faults: FaultInjection) -> TestResult<Fixture> {
        let version = json!({
            "title": "5.2.2", "release": "5.02.C.2.0-0", "model": "Keenetic Ultra",
            "device": "Ultra", "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
            "arch": "aarch64", "sandbox": "stable", "vendor": "Keenetic",
            "manufacturer": "Keenetic Ltd.", "series": "KN", "region": "EA",
            "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
            "ndw": {"components": components, "features": "wifi2ghz"},
        });
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .show_fixture("version", version)
            .build()?;
        let fixture = Fixture::with_router(fake).await?;
        assert!(
            fixture
                .handle()
                .configure("object-group fqdn-keyword words-1 include casino")
        );
        Ok(fixture)
    }

    /// The keyword filter lines of the running configuration, a profile's children each
    /// as its words after the context's.
    fn running(fixture: &Fixture) -> Vec<String> {
        let text = fixture.handle().running_config_text();
        let mut context = String::new();
        let mut found = Vec::new();
        for line in text.lines() {
            if line.starts_with("ip hotspot filter") {
                line.clone_into(&mut context);
                found.push(context.clone());
            } else if line.starts_with(char::is_whitespace) && !context.is_empty() {
                found.push(format!("{context} {}", line.trim()));
            } else {
                context.clear();
            }
        }
        found
    }

    /// The page lists the profiles, assignments and groups and offers the changes.
    #[tokio::test]
    async fn the_page_lists_what_the_router_holds_and_offers_the_changes() -> TestResult {
        let fixture = fixture("base,keyword-filter", FaultInjection::default()).await?;
        for line in [
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter assign host 02:00:00:00:57:01 profile-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let admin = fixture.login("admin").await?;
        let page = text(fixture.get("/ui/r/home/filter/keywords", &admin).await?).await?;
        assert!(
            page.contains("id=\"keyword-filter\"") && page.contains("profile-1"),
            "{page}"
        );
        assert!(
            page.contains("words-1") && page.contains("02:00:00:00:57:01"),
            "{page}"
        );
        for route in [
            "add",
            "edit?name=profile-1",
            "assign-host",
            "assign-interface",
            "remove?name=profile-1",
        ] {
            assert!(
                page.contains(&format!("/ui/r/home/filter/keywords/{route}")),
                "{route}: {page}"
            );
        }
        Ok(())
    }

    /// A router without the component gets the notice and no change; a change is refused
    /// unsent.
    #[tokio::test]
    async fn a_router_without_the_component_says_so_and_offers_nothing() -> TestResult {
        let fixture = fixture("base", FaultInjection::default()).await?;
        let admin = fixture.login("admin").await?;
        let page = text(fixture.get("/ui/r/home/filter/keywords", &admin).await?).await?;
        let notice = tr(Locale::En, keys::WEB_KEYWORD_UNAVAILABLE, None);
        assert!(page.contains(&notice), "{page}");
        assert!(!page.contains("/ui/r/home/filter/keywords/add"), "{page}");
        let before = fixture.handle().request_log().len();
        let refused = text(
            fixture
                .post(
                    "/ui/r/home/filter/keywords/add",
                    &admin,
                    &form(&[("name", "profile-1"), ("confirm", "yes")]),
                )
                .await?,
        )
        .await?;
        assert!(
            refused.contains(&tr(Locale::En, keys::WEB_KEYWORD_ERROR_COMPONENT, None)),
            "{refused}"
        );
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
        Ok(())
    }

    /// A profile is added through its dialog, assigned to a client and removed; a hostile name
    /// is refused unsent, an item the router does not list is 404 and an assigned profile is
    /// not removed.
    #[tokio::test]
    async fn a_profile_is_added_assigned_and_removed() -> TestResult {
        let fixture = fixture("base,keyword-filter", FaultInjection::default()).await?;
        let admin = fixture.login("admin").await?;
        let post = async |path: &str, values: &[(&str, &str)]| {
            fixture.post(path, &admin, &form(values)).await
        };
        let added = post(
            "/ui/r/home/filter/keywords/add",
            &[
                ("name", "profile-1"),
                ("object_group", "words-1"),
                ("enable", "1"),
                ("confirm", "yes"),
            ],
        )
        .await?;
        assert_eq!(added.status(), StatusCode::OK);
        assert!(text(added).await?.contains("id=\"keyword-filter\""));
        let built = running(&fixture);
        assert!(
            built
                .iter()
                .any(|line| line.ends_with("object-group words-1")),
            "{built:?}"
        );

        let before = fixture.handle().request_log().len();
        let hostile = post(
            "/ui/r/home/filter/keywords/add",
            &[("name", "x;reboot"), ("confirm", "yes")],
        )
        .await?;
        let empty = post(
            "/ui/r/home/filter/keywords/add",
            &[("name", ""), ("confirm", "yes")],
        )
        .await?;
        let missing = post(
            "/ui/r/home/filter/keywords/assign-host-remove?mac=02%3A00%3A00%3A00%3A57%3A09",
            &[("confirm", "yes")],
        )
        .await?;
        assert_ne!(hostile.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

        let assigned = post(
            "/ui/r/home/filter/keywords/assign-host",
            &[
                ("mac", "02:00:00:00:57:01"),
                ("profile", "profile-1"),
                ("confirm", "yes"),
            ],
        )
        .await?;
        assert_eq!(assigned.status(), StatusCode::OK);
        let in_use = post(
            "/ui/r/home/filter/keywords/remove?name=profile-1",
            &[("confirm", "yes")],
        )
        .await?;
        assert_eq!(in_use.status(), StatusCode::OK);
        assert!(
            running(&fixture)
                .iter()
                .any(|line| line.contains("filter profile profile-1"))
        );
        let _unassigned = post(
            "/ui/r/home/filter/keywords/assign-host-remove?mac=02%3A00%3A00%3A00%3A57%3A01&profile=profile-1",
            &[("confirm", "yes")],
        )
        .await?;
        let removed = post(
            "/ui/r/home/filter/keywords/remove?name=profile-1",
            &[("confirm", "yes")],
        )
        .await?;
        let said = text(removed).await?;
        assert_eq!(running(&fixture), Vec::<String>::new(), "{said}");
        Ok(())
    }

    /// A refused line of an added profile leaves none: the dialog says the profile was created
    /// and removed again, and the router lists no line of it.
    #[tokio::test]
    async fn a_refused_line_of_an_added_profile_leaves_none_and_the_page_says_so() -> TestResult {
        let said = tr_named(
            Locale::En,
            keys::DOMAINS_KEYWORD_PROFILE_REMOVED,
            "profile-1",
        );
        let fixture = fixture(
            "base,keyword-filter",
            FaultInjection::default().fail_parse_matching("object-group words-1", 1),
        )
        .await?;
        let admin = fixture.login("admin").await?;
        let answered = fixture
            .post(
                "/ui/r/home/filter/keywords/add",
                &admin,
                &form(&[
                    ("name", "profile-1"),
                    ("object_group", "words-1"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        let body = text(answered).await?;
        assert!(body.contains(&said), "{body}");
        assert_eq!(running(&fixture), Vec::<String>::new());
        Ok(())
    }

    /// A viewer is refused every change route and nothing reaches the router.
    #[tokio::test]
    async fn a_viewer_is_refused_every_change() -> TestResult {
        let fixture = fixture("base,keyword-filter", FaultInjection::default()).await?;
        let viewer = fixture.login("viewer").await?;
        let before = fixture.handle().request_log().len();
        for path in [
            "/ui/r/home/filter/keywords/add",
            "/ui/r/home/filter/keywords/edit?name=profile-1",
            "/ui/r/home/filter/keywords/remove?name=profile-1",
            "/ui/r/home/filter/keywords/assign-host",
            "/ui/r/home/filter/keywords/assign-interface",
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
}
