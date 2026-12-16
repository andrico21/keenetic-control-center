//! The monitoring reads: Wi-Fi channels, channel utilisation and spectrum, and the clients'
//! traffic charts. Their shapes are ASSUMED (the capture holds none of them); what these tests
//! pin is what kcc owns: the listed-first rule, the catalog's refusals before anything is sent,
//! the bounds, and what stays out of the logs.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the monitoring read contract"
)]
mod tests {
    use kcc_domain::{
        DomainError, RouterCtx, clients,
        series::{self, MAX_POINTS, MAX_ROWS, Window},
        wifi::monitor,
    };
    use kcc_testkit::{
        FakeRouter, Handle,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use crate::support::{Fixture, PROFILES, TestResult, TraceCapture};

    /// The root POSTs the router has seen: every `show` read with arguments is one.
    fn posts(handle: &Handle) -> usize {
        handle
            .request_log()
            .iter()
            .filter(|record| record.method().as_str() == "POST" && record.path() == "/rci/")
            .count()
    }

    /// A router of a model whose catalog has the `rrd` reads, with `fixtures` replacing
    /// its show answers.
    async fn with_rrd(fixtures: Vec<(&str, Value)>) -> TestResult<Fixture> {
        let builder = fixtures.into_iter().fold(
            FakeRouter::builder(Profile::latest(Model::Kn3810)),
            |builder, (path, value)| builder.show_fixture(path, value),
        );
        Fixture::spawn_builder(builder, None).await
    }

    #[tokio::test]
    async fn the_channels_of_a_listed_radio_are_read_on_every_profile() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;

            let channels = monitor::read_channels(fixture.context(), "WifiMaster0").await?;

            assert_eq!((channels.total, channels.rows.len()), (13, 13));
            assert_eq!(channels.rows.first().and_then(|row| row.number), Some(1));
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_radio_the_router_does_not_list_is_refused_before_any_series_read() -> TestResult {
        let fixture = with_rrd(Vec::new()).await?;
        let window = Window::new("load", None);
        let sent = posts(fixture.handle());

        for radio in [
            "wifimaster0",
            "Bridge0",
            "WifiMaster9",
            "",
            "WifiMaster0\nshow version",
        ] {
            assert!(matches!(
                monitor::read_utilization(fixture.context(), radio, window).await,
                Err(DomainError::ItemAbsent)
            ));
            assert!(matches!(
                monitor::read_spectrum(fixture.context(), (radio, 1), window).await,
                Err(DomainError::ItemAbsent)
            ));
            assert!(matches!(
                monitor::read_channels(fixture.context(), radio).await,
                Err(DomainError::ItemAbsent)
            ));
        }

        assert_eq!(posts(fixture.handle()), sent);
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_model_the_catalog_probed_to_lack_the_series_reads_refuses_them_unsent() -> TestResult
    {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let sent = posts(fixture.handle());
        let window = Window::new("load", None);

        let utilization = monitor::read_utilization(fixture.context(), "WifiMaster0", window).await;
        let spectrum = monitor::read_spectrum(fixture.context(), ("WifiMaster1", 36), window).await;

        assert!(matches!(
            utilization,
            Err(DomainError::Validation { issues: _ })
        ));
        assert!(matches!(
            spectrum,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(posts(fixture.handle()), sent);
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn utilization_and_spectrum_read_as_bounded_series() -> TestResult {
        let fixture = with_rrd(Vec::new()).await?;

        let load = monitor::read_utilization(
            fixture.context(),
            "WifiMaster0",
            Window::new("LOAD", Some(1)),
        )
        .await?;
        let spectrum = monitor::read_spectrum(
            fixture.context(),
            ("WifiMaster1", 36),
            Window::new("dfs", None),
        )
        .await?;

        assert_eq!((load.total, load.skipped, load.points.len()), (24, 0, 24));
        assert_eq!(load.points.last().and_then(|point| point.value), Some(96));
        assert_eq!(
            spectrum.points.last().and_then(|point| point.value),
            Some(144)
        );
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_series_longer_than_the_bound_keeps_the_newest_points() -> TestResult {
        let long: Vec<Value> = (0_u32..2_000).map(|at| json!({"t": at, "v": at})).collect();
        let fixture = with_rrd(vec![(
            "interface/channel-utilization/rrd",
            json!({"WifiMaster0": {"data": long}}),
        )])
        .await?;

        let series =
            monitor::read_utilization(fixture.context(), "WifiMaster0", Window::new("load", None))
                .await?;

        assert_eq!((series.points.len(), series.total), (MAX_POINTS, 2_000));
        assert_eq!(
            series.points.last().and_then(|point| point.time),
            Some(1_999)
        );
        assert_eq!(
            series.points.first().and_then(|point| point.time),
            Some(2_000 - i64::try_from(MAX_POINTS)?)
        );
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn an_attribute_detail_or_channel_the_catalog_refuses_sends_nothing() -> TestResult {
        let fixture = with_rrd(Vec::new()).await?;
        let sent = posts(fixture.handle());

        for window in [
            Window::new("load; reboot", None),
            Window::new("", None),
            Window::new("active", None),
            Window::new("load", Some(9)),
        ] {
            assert!(matches!(
                monitor::read_utilization(fixture.context(), "WifiMaster0", window).await,
                Err(DomainError::Validation { issues: _ })
            ));
        }
        assert!(matches!(
            monitor::read_spectrum(
                fixture.context(),
                ("WifiMaster1", 36),
                Window::new("x", None)
            )
            .await,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(posts(fixture.handle()), sent);
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn the_summary_ranks_the_clients_and_bounds_the_rows() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let ranking = clients::traffic::read_summary(
                fixture.context(),
                Window::new("rxbytes", Some(0)),
                None,
            )
            .await?;
            assert_eq!((ranking.total, ranking.rows.len()), (6, 6));
            let busiest = ranking.rows.last().ok_or("no row")?;
            assert_eq!(busiest.name.as_deref(), Some("host-6"));
            assert_eq!(busiest.values.get("rxbytes"), Some(&600_000));
            fixture.shutdown().await?;
        }
        let many: Vec<Value> = (0_u32..300)
            .map(|at| json!({"mac": at.to_string(), "rxbytes": at}))
            .collect();
        let fixture =
            Fixture::spawn_with_show(PROFILES[0], [("ip/hotspot/summary", json!({"host": many}))])
                .await?;
        let ranking = clients::traffic::read_summary(
            fixture.context(),
            Window::new("rxbytes", None),
            Some(500),
        )
        .await?;
        assert_eq!((ranking.rows.len(), ranking.total), (MAX_ROWS, 300));
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn the_summary_refuses_what_the_catalog_refuses_before_a_request() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let sent = posts(fixture.handle());

        for window in [Window::new("rxbytes extra", None), Window::new("rx", None)] {
            assert!(matches!(
                clients::traffic::read_summary(fixture.context(), window, None).await,
                Err(DomainError::Validation { issues: _ })
            ));
        }
        assert_eq!(posts(fixture.handle()), sent);
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_client_series_is_read_for_a_listed_client_in_the_routers_spelling() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;

            let unlisted = clients::traffic::read_series(
                fixture.context(),
                "02:00:00:00:10:0A",
                Window::new("rxspeed", None),
            )
            .await;
            assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));

            let series = clients::traffic::read_series(
                fixture.context(),
                "02:00:00:00:10:03",
                Window::new("RxSpeed", Some(2)),
            )
            .await?;
            assert_eq!(
                series.points.last().and_then(|point| point.value),
                Some(72_000)
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_client_series_is_asked_for_with_the_mac_the_router_lists() -> TestResult {
        let listed = "02:00:00:00:10:ab";
        let fixture = Fixture::spawn_with_show(
            PROFILES[1],
            [
                (
                    "ip/hotspot",
                    json!({"host": [{"mac": listed, "name": "host-1", "interface": "Bridge0"}]}),
                ),
                (
                    "ip/hotspot/rrd",
                    json!({listed: {"data": [{"t": 1_u8, "v": 42_u8}]}}),
                ),
            ],
        )
        .await?;

        let series = clients::traffic::read_series(
            fixture.context(),
            "02:00:00:00:10:AB",
            Window::new("rxbytes", None),
        )
        .await?;

        assert_eq!(series.points.last().and_then(|point| point.value), Some(42));
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn an_unlisted_client_series_sends_no_series_request() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let sent = posts(fixture.handle());

        for mac in ["02:00:00:00:99:99", "not-a-mac", "02:00:00:00:10:03 rrd"] {
            assert!(matches!(
                clients::traffic::read_series(fixture.context(), mac, Window::new("rxbytes", None))
                    .await,
                Err(DomainError::ItemAbsent)
            ));
        }
        assert_eq!(posts(fixture.handle()), sent);
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn no_client_row_is_logged_while_the_charts_are_read() -> TestResult {
        let logs = TraceCapture::install();
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let ctx: &RouterCtx = fixture.context();

        drop(clients::traffic::read_summary(ctx, Window::new("rxbytes", None), None).await?);
        drop(clients::traffic::read_chart(ctx).await?);
        drop(
            clients::traffic::read_series(ctx, "02:00:00:00:10:03", Window::new("rxbytes", None))
                .await?,
        );

        let text = logs.text()?;
        assert!(!text.contains("02:00:00:00:10:03"));
        assert!(!text.contains("host-3"));
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_spectrum_read_sends_the_radio_the_channel_the_attribute_and_the_detail() -> TestResult
    {
        let fixture = with_rrd(Vec::new()).await?;

        drop(
            monitor::read_spectrum(
                fixture.context(),
                ("WifiMaster1", 36),
                Window::new("DFS", Some(2)),
            )
            .await?,
        );

        let log = fixture.handle().request_log();
        let (path, arguments) = log
            .iter()
            .flat_map(kcc_testkit::RequestRecord::show_arguments)
            .last()
            .ok_or("no show read")?;
        assert_eq!(path, "show interface spectrum rrd");
        assert_eq!(
            arguments,
            &json!({"name": "WifiMaster1", "channel": 36_u32, "attribute": "dfs", "detail": "2"})
        );
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_radio_with_more_channels_than_the_bound_keeps_the_first_ones() -> TestResult {
        let listed: Vec<Value> = (0_u32..500)
            .map(|number| json!({"number": number}))
            .collect();
        let fixture =
            with_rrd(vec![("interface/channels", json!({"WifiMaster0": listed}))]).await?;

        let channels = monitor::read_channels(fixture.context(), "WifiMaster0").await?;

        assert_eq!(
            (channels.rows.len(), channels.total),
            (monitor::MAX_CHANNELS, 500)
        );
        assert_eq!(channels.rows.first().and_then(|row| row.number), Some(0));
        fixture.shutdown().await
    }

    #[tokio::test]
    async fn a_refused_series_read_is_told_apart_from_a_failed_one() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let lacking =
            monitor::read_utilization(fixture.context(), "WifiMaster0", Window::new("load", None))
                .await;
        let absent =
            monitor::read_utilization(fixture.context(), "WifiMaster9", Window::new("load", None))
                .await;

        assert!(lacking.as_ref().is_err_and(series::is_unavailable));
        assert!(
            absent
                .as_ref()
                .is_err_and(|error| !series::is_unavailable(error))
        );
        fixture.shutdown().await
    }
}
