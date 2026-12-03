//! A line typed into `kcc_rci_help` never reaches a log line, whatever filter an operator
//! asks for: kcc holds `rmcp`, which logs every call's arguments, at INFO (todo 41 fix round).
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
    reason = "acceptance assertions establish the tool's contract"
)]
mod tests {
    use kcc_mcp::log_filter;
    use kcc_testkit::{FakeRouter, log_capture, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// Calls the tool once, over the real session, with a line that holds `marker` after
    /// the first word that is not a keyword.
    async fn call_with(marker: &str) -> TestResult {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        let answered = lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": format!("user admin password {marker} ")}),
                false,
            )
            .await?;
        assert!(answered.error().is_none(), "{answered:?}");
        lab.stop().await
    }

    /// With the filter kcc builds from `trace`, the real call path logs no typed word,
    /// while kcc's own lines still pass; without it `rmcp` writes the arguments, so the
    /// test can fail.
    #[tokio::test]
    async fn the_typed_line_is_never_logged_even_at_trace() -> TestResult {
        let marker = format!("planted{}", 3_u8.pow(5));
        {
            let (captured, _guard) = log_capture::start();
            call_with(&marker).await?;
            assert!(
                captured.text().contains(&marker),
                "an unfiltered log shows what rmcp writes at DEBUG and TRACE"
            );
        }
        let directives = log_filter::pin("trace").directives;
        let (captured, _guard) = log_capture::start_filtered(&directives)?;
        call_with(&marker).await?;
        let logged = captured.text();
        assert!(!logged.contains(&marker), "{directives}: {logged}");
        assert!(
            logged.contains("kcc_rci"),
            "the other targets keep the level asked for: {logged}"
        );
        Ok(())
    }
}
