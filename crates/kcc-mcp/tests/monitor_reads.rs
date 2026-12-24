//! The monitoring reads over MCP: `kcc_wifi_read` (`channels`, `channel_utilization`,
//! `spectrum`) and `kcc_clients_read` (`traffic_summary`, `traffic_chart`, `traffic_series`)
//! validate their arguments in the domain, like the Web and the CLI, and a refusal sends nothing.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_testkit::{
        FakeRouter,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use super::lab::{Lab, Reply, TestResult, admin};

    /// A lab of one fake `lab-1` of a model whose catalog has the `rrd` reads.
    async fn lab() -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::latest(Model::Kn3810)).build()?;
        Lab::start(vec![("lab-1", fake)], admin()).await
    }

    /// How many root POSTs `lab-1` has seen.
    fn posts(lab: &Lab) -> TestResult<usize> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter(|record| record.method().as_str() == "POST" && record.path() == "/rci/")
            .count())
    }

    /// Calls `tool` with `arguments` and returns what it answered.
    async fn call(lab: &Lab, tool: &str, arguments: Value) -> TestResult<Reply> {
        lab.call(tool, arguments, false).await
    }

    #[tokio::test]
    async fn the_wifi_monitor_reads_answer_with_bounded_series() -> TestResult {
        let lab = lab().await?;

        let channels = call(
            &lab,
            "kcc_wifi_read",
            json!({"host":"lab-1","op":"channels","name":"WifiMaster1"}),
        )
        .await?;
        let load = call(
            &lab,
            "kcc_wifi_read",
            json!({"host":"lab-1","op":"channel_utilization","name":"WifiMaster0","attribute":"load","detail":1_u8}),
        )
        .await?;
        let spectrum = call(
            &lab,
            "kcc_wifi_read",
            json!({"host":"lab-1","op":"spectrum","name":"WifiMaster1","channel":36_u8,"attribute":"dfs"}),
        )
        .await?;

        assert_eq!(
            channels.value()?.pointer("/value/total"),
            Some(&json!(6_u8))
        );
        assert_eq!(load.value()?.pointer("/value/total"), Some(&json!(24_u8)));
        assert_eq!(
            spectrum
                .value()?
                .pointer("/value/points")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(24)
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_wifi_monitor_read_the_domain_refuses_sends_no_request() -> TestResult {
        let lab = lab().await?;
        let sent = posts(&lab)?;
        let refused = [
            json!({"host":"lab-1","op":"channel_utilization","name":"wifimaster0","attribute":"load"}),
            json!({"host":"lab-1","op":"channel_utilization","name":"WifiMaster0","attribute":"load; reboot"}),
            json!({"host":"lab-1","op":"channel_utilization","name":"WifiMaster0","attribute":"load","detail":99_u8}),
            json!({"host":"lab-1","op":"channel_utilization","name":"WifiMaster0"}),
            json!({"host":"lab-1","op":"spectrum","name":"WifiMaster1","attribute":"load"}),
            json!({"host":"lab-1","op":"channels","name":"Bridge0"}),
            json!({"host":"lab-1","op":"channels"}),
        ];

        for arguments in refused {
            let answer = call(&lab, "kcc_wifi_read", arguments.clone()).await?;
            assert!(answer.error().is_some(), "{arguments}: {answer:?}");
        }

        assert_eq!(posts(&lab)?, sent);
        lab.stop().await
    }

    #[tokio::test]
    async fn the_client_traffic_reads_rank_chart_and_series() -> TestResult {
        let lab = lab().await?;

        let summary = call(
            &lab,
            "kcc_clients_read",
            json!({"host":"lab-1","op":"traffic_summary","attribute":"rxbytes","count":3_u8}),
        )
        .await?;
        let series = call(
            &lab,
            "kcc_clients_read",
            json!({"host":"lab-1","op":"traffic_series","mac":"02:00:00:00:10:03","attribute":"rxspeed"}),
        )
        .await?;

        assert_eq!(summary.value()?.pointer("/value/total"), Some(&json!(6_u8)));
        assert_eq!(series.value()?.pointer("/value/total"), Some(&json!(24_u8)));
        lab.stop().await
    }

    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_traffic_chart_is_read_where_the_model_has_it_and_refused_unsent_elsewhere()
    -> TestResult {
        let chart = json!({"host":"lab-1","op":"traffic_chart"});
        let has_it = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;
        let read = call(&has_it, "kcc_clients_read", chart.clone()).await?;
        assert_eq!(read.value()?.pointer("/value/total"), Some(&json!(6_u8)));
        has_it.stop().await?;

        let lacks_it = lab().await?;
        let sent = posts(&lacks_it)?;
        let refused = call(&lacks_it, "kcc_clients_read", chart).await?;
        assert_eq!(refused.error(), Some("validation_failed"));
        assert_eq!(posts(&lacks_it)?, sent);
        lacks_it.stop().await
    }

    #[tokio::test]
    async fn a_traffic_read_for_an_unlisted_client_or_a_bad_attribute_sends_no_request()
    -> TestResult {
        let lab = lab().await?;
        let sent = posts(&lab)?;
        let refused = [
            json!({"host":"lab-1","op":"traffic_series","mac":"02:00:00:00:99:99","attribute":"rxbytes"}),
            json!({"host":"lab-1","op":"traffic_series","attribute":"rxbytes"}),
            json!({"host":"lab-1","op":"traffic_summary","attribute":"rxbytes extra"}),
            json!({"host":"lab-1","op":"traffic_summary"}),
        ];

        for arguments in refused {
            let answer = call(&lab, "kcc_clients_read", arguments.clone()).await?;
            assert!(answer.error().is_some(), "{arguments}: {answer:?}");
        }

        assert_eq!(posts(&lab)?, sent);
        lab.stop().await
    }
}
