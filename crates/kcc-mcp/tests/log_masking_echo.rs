//! What a client types into a call that is refused, or into a completion, is not logged
//! either: the refusal quotes it back and the completion repeats its last word (todo 48).
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;
#[expect(
    dead_code,
    reason = "the shared schema reading of the log masking suites; this suite needs part of it"
)]
#[path = "support/schema.rs"]
mod schema;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the log writer's contract"
)]
mod tests {
    use kcc_testkit::{FakeRouter, log_capture, model::Profile};
    use rmcp::model::CallToolRequestParams;
    use serde_json::json;

    use super::{
        lab::{Lab, TestResult, admin},
        schema::around,
    };

    /// A secret put into a member of the wrong type is quoted back by the refusal; the log
    /// shows the refusal without it.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_value_in_a_member_of_the_wrong_type_is_hidden_in_the_refusal() -> TestResult {
        let marker = format!("typed{}", 5_u16.pow(4));
        for reveal in [false, true] {
            let (captured, _guard) = log_capture::start_masked(reveal);
            let router = FakeRouter::builder(Profile::default()).build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
            drop(
                lab.client
                    .call_tool(
                        CallToolRequestParams::new("kcc_rci_execute").with_arguments(
                            json!({"host": "lab-1", "confirm": marker})
                                .as_object()
                                .cloned()
                                .unwrap_or_default(),
                        ),
                    )
                    .await,
            );
            lab.stop().await?;
            let logged = captured.text();
            assert_eq!(
                logged.contains(&marker),
                reveal,
                "reveal={reveal}: {}",
                around(&logged, &marker)
            );
            assert!(
                logged.contains("invalid type"),
                "the refusal is logged: reveal={reveal}"
            );
        }
        Ok(())
    }

    /// The typed `prefix` of `kcc_rci_help` and the `query` of `kcc_catalog_search` are hidden.
    ///
    /// A prefix may end in the word being typed, which the answer repeats; kcc's own lines
    /// stay.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_typed_prefix_and_query_are_hidden_next_to_kcc_own_lines() -> TestResult {
        let marker = format!("typed{}", 3_u16.pow(5));
        for reveal in [false, true] {
            let (captured, _guard) = log_capture::start_masked(reveal);
            let router = FakeRouter::builder(Profile::default()).build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
            for prefix in [
                format!("user admin password {marker} "),
                format!("user admin password {marker}"),
            ] {
                let help = lab
                    .call(
                        "kcc_rci_help",
                        json!({"host": "lab-1", "prefix": prefix}),
                        false,
                    )
                    .await?;
                assert!(help.error().is_none(), "{help:?}");
            }
            let search = lab
                .call(
                    "kcc_catalog_search",
                    json!({"host": "lab-1", "query": format!("password {marker}")}),
                    false,
                )
                .await?;
            assert!(search.error().is_none(), "{search:?}");
            lab.stop().await?;
            let logged = captured.text();
            assert_eq!(
                logged.contains(&marker),
                reveal,
                "reveal={reveal}: {}",
                around(&logged, &marker)
            );
            assert!(
                logged.contains("kcc_rci"),
                "kcc's own lines keep the level asked for: reveal={reveal}"
            );
        }
        Ok(())
    }
}
