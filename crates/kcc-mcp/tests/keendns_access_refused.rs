//! `kcc_keendns_write` `proxy_access` when a line is refused: the entry is never published
//! without its protection, and the reply says what is left.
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
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// A lab of one fake `lab-1` that publishes `app-1` and `app-2` and carries `faults`.
    async fn lab_with(faults: FaultInjection) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in ["ip http proxy app-1", "ip http proxy app-2"] {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// A refused line of a password-protected mode never publishes the entry, and the reply
    /// says what is left.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_refused_line_of_an_access_mode_never_publishes_the_entry_and_says_so() -> TestResult
    {
        for (refused, left) in [
            (
                "ip http proxy app-1 auth",
                keys::DOMAINS_KEENDNS_ACCESS_UNCHANGED,
            ),
            (
                "security-level public",
                keys::DOMAINS_KEENDNS_ACCESS_RESTORED,
            ),
        ] {
            let lab = lab_with(FaultInjection::default().fail_parse_matching(refused, 1)).await?;

            let reply = lab
                .call(
                    "kcc_keendns_write",
                    json!({"host":"lab-1","op":"proxy_access","name":"app-1","value":"password","confirm":true}),
                    false,
                )
                .await?;

            assert_eq!(
                reply.error(),
                Some("router_rejected"),
                "{refused}: {reply:?}"
            );
            let running = lab.router("lab-1")?.running_config_text();
            assert!(
                !running.contains("app-1 security-level public"),
                "{refused}: published: {running}"
            );
            assert!(!running.contains("app-1 auth"), "{refused}: {running}");
            assert_eq!(
                reply
                    .failure()
                    .and_then(|failure| failure.get("message"))
                    .and_then(serde_json::Value::as_str),
                Some(tr_named(Locale::En, left, "app-1").as_str()),
                "{refused}"
            );
            lab.stop().await?;
        }
        Ok(())
    }

    /// A refused line of an addition removes the entry again, never leaves it published, and the
    /// reply says what is left.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_refused_line_of_an_addition_removes_the_entry_and_says_so() -> TestResult {
        for refused in ["blog upstream", "blog auth", "blog security-level public"] {
            let lab = lab_with(FaultInjection::default().fail_parse_matching(refused, 1)).await?;

            let reply = lab
                .call(
                    "kcc_keendns_write",
                    json!({"host":"lab-1","op":"proxy_add","name":"blog","value":"http",
                        "target":"192.0.2.40","port":80_u16,"access":"password","confirm":true}),
                    false,
                )
                .await?;

            assert_eq!(
                reply.error(),
                Some("router_rejected"),
                "{refused}: {reply:?}"
            );
            let running = lab.router("lab-1")?.running_config_text();
            assert!(
                !running.contains("ip http proxy blog"),
                "{refused}: {running}"
            );
            assert_eq!(
                reply
                    .failure()
                    .and_then(|failure| failure.get("message"))
                    .and_then(serde_json::Value::as_str),
                Some(tr_named(Locale::En, keys::DOMAINS_KEENDNS_ENTRY_REMOVED, "blog").as_str()),
                "{refused}"
            );
            lab.stop().await?;
        }
        Ok(())
    }
}
