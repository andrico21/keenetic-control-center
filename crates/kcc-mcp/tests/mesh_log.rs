//! `kcc_mesh_read` `log`: the continued exchange read and bounded; and no read tool sends the
//! update-channel list to the router.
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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The real-shape transition log answers of a KN-1811 on 5.1.10, synthetic values.
    const REAL_LOG: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-mws-log.json");

    /// How many times the router `lab-1` was asked for its update channels.
    fn asked(lab: &Lab) -> TestResult<usize> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter(|record| {
                record
                    .commands()
                    .flatten()
                    .any(|line| line == "components list-sandboxes")
            })
            .count())
    }

    #[tokio::test]
    async fn the_log_is_read_from_the_continued_exchange_and_bounded() -> TestResult {
        let answers: Vec<Value> = serde_json::from_str::<Value>(REAL_LOG)?
            .as_array()
            .cloned()
            .ok_or("answers")?;
        let fake = FakeRouter::builder(Profile::default())
            .continued_fixture("show/mws/log", answers)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let read = lab
            .call(
                "kcc_mesh_read",
                json!({"host":"lab-1","op":"log","max_lines":2_u8}),
                false,
            )
            .await?;

        let rows = read
            .value()?
            .pointer("/value/entries")
            .and_then(Value::as_array)
            .ok_or("rows")?;
        assert_eq!(
            rows.iter()
                .map(|row| row.get("id").cloned())
                .collect::<Vec<_>>(),
            [Some(json!(102_u8)), Some(json!(103_u8))]
        );
        let refused = lab
            .call(
                "kcc_mesh_read",
                json!({"host":"lab-1","op":"log","max_lines":0_u8}),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("invalid_arguments"), "{refused:?}");
        lab.stop().await
    }

    /// No read tool asks the router for its update channels.
    ///
    /// The command is a write-class action in the catalog: no role can send it from
    /// `kcc_components_read`.
    #[tokio::test]
    async fn no_read_tool_sends_the_update_channel_list_to_the_router() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let reply = lab
            .call(
                "kcc_components_read",
                json!({"host":"lab-1","op":"sandboxes"}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), Some("invalid_arguments"), "{reply:?}");
        assert_eq!(asked(&lab)?, 0, "the router was asked");
        lab.stop().await
    }
}
