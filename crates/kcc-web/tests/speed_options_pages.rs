//! Todo 44: the speed limits on the clients page and the options of the segments page. A
//! client's limit is set and removed by its MAC address, the neighbour's limit staying; a
//! limit the router lists none for is 404 and sends nothing; a rate out of range comes back
//! under its field; a viewer is refused every route; each option is written and listed.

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
#[path = "speed_options_pages/guards.rs"]
mod guards;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "speed_options_pages/segment_options.rs"]
mod segment_options;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "speed_options_pages/topology.rs"]
mod topology;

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

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{en, form, text},
        web::Fixture,
    };

    /// The lines of the running configuration that mention `word`, trimmed.
    pub(crate) fn running(fixture: &Fixture, word: &str) -> Vec<String> {
        fixture
            .handle()
            .running_config_text()
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(word))
            .map(str::to_owned)
            .collect()
    }

    /// Todo 44 (B4): a client's limit is set by its MAC address and listed under the table.
    ///
    /// A removal of a MAC address the router lists no limit for is 404 and sends nothing, and
    /// the removal of a listed one leaves the neighbour's limit.
    #[tokio::test]
    async fn a_client_limit_is_set_listed_and_removed_by_its_mac() -> TestResult {
        let fixture = Fixture::new().await?;
        assert!(
            fixture
                .handle()
                .configure("ip traffic-shape host 02:00:00:00:44:02 rate 2000")
        );
        let admin = fixture.login("admin").await?;

        let set = fixture
            .post(
                "/ui/r/home/clients/speed",
                &admin,
                &form(&[
                    ("mac", "02:00:00:00:44:01"),
                    ("rate", "5000"),
                    ("upstream", "800"),
                    ("confirm", "yes"),
                ]),
            )
            .await?;
        assert_eq!(set.status(), StatusCode::OK);
        let answer = text(set).await?;
        assert!(answer.contains("id=\"clients-speed\""), "{answer}");
        assert!(answer.contains("hx-swap-oob=\"true\""), "{answer}");
        assert!(answer.contains("02:00:00:00:44:01"), "{answer}");
        assert_eq!(
            running(&fixture, "traffic-shape"),
            [
                "ip traffic-shape host 02:00:00:00:44:02 rate 2000",
                "ip traffic-shape host 02:00:00:00:44:01 rate 5000 asymmetric 800"
            ]
        );
        let page = text(fixture.get("/ui/r/home/clients", &admin).await?).await?;
        assert!(page.contains("id=\"clients-speed\""), "{page}");
        assert!(
            page.contains("/ui/r/home/clients/speed-remove?mac="),
            "{page}"
        );

        let before = fixture.handle().request_log().len();
        let unlisted = fixture
            .post(
                "/ui/r/home/clients/speed-remove?mac=02%3A00%3A00%3A00%3A44%3A09",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(unlisted.status(), StatusCode::NOT_FOUND);
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

        let removed = fixture
            .post(
                "/ui/r/home/clients/speed-remove?mac=02%3A00%3A00%3A00%3A44%3A01",
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(removed.status(), StatusCode::OK);
        assert_eq!(
            running(&fixture, "traffic-shape"),
            ["ip traffic-shape host 02:00:00:00:44:02 rate 2000"]
        );
        Ok(())
    }

    /// Todo 44 (B4): a rate out of range or a MAC address that is none is refused under its
    /// field before anything is sent; so is a limit of unregistered clients with no rate.
    #[tokio::test]
    async fn a_bad_rate_or_address_is_refused_under_its_field() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();

        for (path, pairs, rule) in [
            (
                "/ui/r/home/clients/speed",
                vec![("mac", "02:00:00:00:44:01"), ("rate", "0")],
                keys::WEB_OPTIONS_ERROR_RATE,
            ),
            (
                "/ui/r/home/clients/speed",
                vec![("mac", "not-a-mac"), ("rate", "5000")],
                keys::WEB_CLIENTS_SPEED_MAC_ERROR,
            ),
            (
                "/ui/r/home/clients/unregistered-limit",
                vec![("rate", "100000001")],
                keys::WEB_OPTIONS_ERROR_RATE,
            ),
        ] {
            let response = fixture
                .post(
                    path,
                    &admin,
                    &form(&[pairs, vec![("confirm", "yes")]].concat()),
                )
                .await?;
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{path}"
            );
            let body = text(response).await?;
            assert!(body.contains(&en(rule)), "{path}: {body}");
        }
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
        Ok(())
    }

    /// Todo 44 (B4): the limit of every unregistered client is set and removed; removing it
    /// while the router has none is 404.
    #[tokio::test]
    async fn the_unregistered_client_limit_is_set_and_removed() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let removal = "/ui/r/home/clients/unregistered-limit-remove";

        let none = fixture
            .post(removal, &admin, &form(&[("confirm", "yes")]))
            .await?;
        assert_eq!(none.status(), StatusCode::NOT_FOUND);
        let set = fixture
            .post(
                "/ui/r/home/clients/unregistered-limit",
                &admin,
                &form(&[("rate", "1500"), ("confirm", "yes")]),
            )
            .await?;
        assert_eq!(set.status(), StatusCode::OK);
        assert_eq!(
            running(&fixture, "traffic-shape"),
            ["ip traffic-shape unknown-host rate 1500"]
        );

        let gone = fixture
            .post(removal, &admin, &form(&[("confirm", "yes")]))
            .await?;
        assert_eq!(gone.status(), StatusCode::OK);
        assert_eq!(running(&fixture, "traffic-shape"), Vec::<String>::new());
        Ok(())
    }

    /// Todo 44 (B3, B4): a viewer is refused every route of the limits and the options, on the
    /// dialog and on the change, and the router receives nothing.
    #[tokio::test]
    async fn a_viewer_is_refused_every_limit_and_option_route() -> TestResult {
        let fixture = Fixture::new().await?;
        let viewer = fixture.login("viewer").await?;
        let before = fixture.handle().request_log().len();

        for path in [
            "/ui/r/home/clients/speed?mac=02%3A00%3A00%3A00%3A44%3A01",
            "/ui/r/home/clients/speed-remove?mac=02%3A00%3A00%3A00%3A44%3A01",
            "/ui/r/home/clients/unregistered-limit",
            "/ui/r/home/clients/unregistered-limit-remove",
            "/ui/r/home/segments/options/mdns",
            "/ui/r/home/segments/options/igmp-proxy",
            "/ui/r/home/segments/options/igmp-role?name=Bridge0",
            "/ui/r/home/segments/options/pppoe-pass",
            "/ui/r/home/segments/options/pppoe-pass-remove",
            "/ui/r/home/segments/options/ipv6-subnet",
            "/ui/r/home/segments/options/ipv6-subnet-remove?name=Home",
            "/ui/r/home/segments/options/speed?name=Bridge0",
            "/ui/r/home/segments/options/speed-remove?name=Bridge0",
            "/ui/r/home/segments/options/filter?name=Bridge0",
            "/ui/r/home/segments/options/filter-remove?name=Bridge0&kind=profile",
        ] {
            let dialog = fixture.get(path, &viewer).await?;
            assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "GET {path}");
            let change = fixture
                .post(
                    path,
                    &viewer,
                    &form(&[
                        ("rate", "5000"),
                        ("mac", "02:00:00:00:44:01"),
                        ("confirm", "yes"),
                    ]),
                )
                .await?;
            assert_eq!(change.status(), StatusCode::FORBIDDEN, "POST {path}");
        }
        assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
        Ok(())
    }
}
