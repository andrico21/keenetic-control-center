//! `IntelliQoS` and the application filter on the Web: both pages list what the router holds, a
//! change opens a dialog and runs through the `ntce` domain, an upstream limit asks for the
//! management confirmation first, a removal of an item the router does not list is 404 and
//! sends nothing, a hostile name is refused unsent and a viewer is refused every route.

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
#[path = "ntce_pages/assigned.rs"]
mod assigned;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "ntce_pages/refusals.rs"]
mod refusals;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::keys;
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::json;

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{en_with, form, text},
        web::Fixture,
    };

    /// A web fixture whose router `home` lists the applications `app-1` to `app-3` and the
    /// group `group-1`.
    pub(crate) async fn fixture() -> TestResult<Fixture> {
        faulted(FaultInjection::default()).await
    }

    /// As [`fixture`], over a router carrying `faults`.
    pub(crate) async fn faulted(faults: FaultInjection) -> TestResult<Fixture> {
        let row = |id: u32, short: &str| json!({"id-num": id, "short": short, "long": "long"});
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .show_fixture(
                "ntce/applications",
                json!({"application": [row(1, "app-1"), row(2, "app-2"), row(3, "app-3")]}),
            )
            .show_fixture("ntce/groups", json!({"group": [row(1, "group-1")]}))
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

    /// Both pages render their region and offer their changes to an administrator.
    #[tokio::test]
    async fn the_pages_list_what_the_router_holds_and_offer_the_changes() -> TestResult {
        let fixture = fixture().await?;
        for line in [
            "ntce qos enable",
            "ntce qos category surfing priority 1",
            "ntce upstream rate-limit ISP input 100",
            "ntce filter profile profile-1 type deny",
            "ntce filter assign host 02:00:00:00:57:01 profile-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let admin = fixture.login("admin").await?;

        let qos = text(fixture.get("/ui/r/home/qos", &admin).await?).await?;
        let filter = text(
            fixture
                .get("/ui/r/home/filter/applications", &admin)
                .await?,
        )
        .await?;

        assert!(
            qos.contains("id=\"ntce-qos\"") && qos.contains("surfing"),
            "{qos}"
        );
        assert!(qos.contains("/ui/r/home/ntce/upstream"), "{qos}");
        assert!(qos.contains("/ui/r/home/ntce/upstream-remove?"), "{qos}");
        assert!(
            filter.contains("id=\"ntce-filter\"") && filter.contains("profile-1"),
            "{filter}"
        );
        assert!(filter.contains("02:00:00:00:57:01"), "{filter}");
        assert!(filter.contains("/ui/r/home/ntce/profile-add"), "{filter}");
        Ok(())
    }

    /// `IntelliQoS` is switched through its dialog and read back into the region.
    #[tokio::test]
    async fn intelliqos_is_switched_through_its_dialog() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;

        let dialog = fixture.get("/ui/r/home/ntce/qos?on=1", &admin).await?;
        let applied = fixture
            .post(
                "/ui/r/home/ntce/qos?on=1",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;

        assert_eq!(dialog.status(), StatusCode::OK);
        assert_eq!(applied.status(), StatusCode::OK);
        let answer = text(applied).await?;
        assert!(
            answer.contains("id=\"ntce-qos\"") && answer.contains("hx-swap-oob=\"true\""),
            "{answer}"
        );
        assert_eq!(running(&fixture, "qos"), ["qos enable"]);
        Ok(())
    }

    /// An upstream limit is a management change: it asks for the confirmation first and sends
    /// nothing, then runs once confirmed.
    #[tokio::test]
    async fn an_upstream_limit_asks_for_the_management_confirmation_first() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();
        let values = [
            ("interface", "ISP"),
            ("direction", "input"),
            ("rate", "100"),
        ];

        let asked = fixture
            .post("/ui/r/home/ntce/upstream", &admin, &form(&values))
            .await?;
        let sent = commands_since(&fixture, before);
        let mut confirmed = values.to_vec();
        confirmed.push(("confirm", "yes"));
        let ran = fixture
            .post("/ui/r/home/ntce/upstream", &admin, &form(&confirmed))
            .await?;

        assert_eq!(asked.status(), StatusCode::OK);
        assert_eq!(
            sent,
            Vec::<String>::new(),
            "nothing was sent before the confirmation"
        );
        assert_eq!(ran.status(), StatusCode::OK);
        assert_eq!(
            running(&fixture, "upstream rate-limit ISP input"),
            ["upstream rate-limit ISP input 100"]
        );
        Ok(())
    }

    /// A profile is added through its dialog, assigned to a client and removed; a hostile name
    /// is refused and sends nothing, and an assigned profile is not removed.
    #[tokio::test]
    async fn a_profile_is_added_assigned_and_removed() -> TestResult {
        let fixture = fixture().await?;
        let admin = fixture.login("admin").await?;

        let added = fixture
            .post(
                "/ui/r/home/ntce/profile-add",
                &admin,
                &form(&[
                    ("name", "profile-1"),
                    ("kind", "deny"),
                    ("applications", "app-1, app-2"),
                    ("groups", "group-1"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        assert_eq!(added.status(), StatusCode::OK);
        let answer = text(added).await?;
        assert!(answer.contains("id=\"ntce-filter\""), "{answer}");
        let built = fixture.handle().running_config_text();
        assert!(
            built.contains("ntce filter profile profile-1")
                && running(&fixture, "application app-1").len() == 1
                && running(&fixture, "group group-1").len() == 1,
            "{built}"
        );

        let before = fixture.handle().request_log().len();
        let hostile = fixture
            .post(
                "/ui/r/home/ntce/profile-add",
                &admin,
                &form(&[("name", "x;reboot"), ("kind", "deny"), ("confirm", "yes")]),
            )
            .await?;
        let empty = fixture
            .post(
                "/ui/r/home/ntce/profile-add",
                &admin,
                &form(&[("name", ""), ("kind", "deny"), ("confirm", "yes")]),
            )
            .await?;
        assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_ne!(hostile.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

        let assigned = fixture
            .post(
                "/ui/r/home/ntce/assign-host",
                &admin,
                &form(&[
                    ("mac", "02:00:00:00:57:01"),
                    ("profile", "profile-1"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        assert_eq!(assigned.status(), StatusCode::OK);
        let missing = fixture
            .post(
                "/ui/r/home/ntce/assign-host-remove?mac=02%3A00%3A00%3A00%3A57%3A09",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let in_use = fixture
            .post(
                "/ui/r/home/ntce/profile-remove?name=profile-1",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(in_use.status(), StatusCode::OK);
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("ntce filter profile profile-1")
        );
        let _removed = fixture
            .post(
                "/ui/r/home/ntce/assign-host-remove?mac=02%3A00%3A00%3A00%3A57%3A01&profile=profile-1",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        let _profile = fixture
            .post(
                "/ui/r/home/ntce/profile-remove?name=profile-1",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("filter profile")
        );
        Ok(())
    }

    /// A failed read of the analyser's counters is told, not left out as if the router had
    /// none.
    #[tokio::test]
    async fn failed_analyser_counters_are_told() -> TestResult {
        let fixture =
            faulted(FaultInjection::default().fail_read_matching("show/ntce/status", 100)).await?;
        let admin = fixture.login("admin").await?;

        let qos = text(fixture.get("/ui/r/home/qos", &admin).await?).await?;

        assert!(
            qos.contains(&en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")])),
            "{qos}"
        );
        Ok(())
    }
}
