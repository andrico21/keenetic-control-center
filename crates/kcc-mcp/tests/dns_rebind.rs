//! `kcc_dns_write` `rebind_protect`: `auto`, `strict` and `off`, and no other mode.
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
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// Todo 34: the protection is set to each mode on a router that keeps the real shape
    /// (`rebind-protect auto`), and a mode the router does not know is refused unsent.
    #[tokio::test]
    async fn the_rebind_protection_is_set_both_ways_and_an_unknown_mode_is_refused() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        assert!(
            lab.router("lab-1")?
                .configure("dns-proxy rebind-protect auto")
        );
        for (mode, expected) in [
            ("off", None),
            ("strict", Some("rebind-protect strict")),
            ("auto", Some("rebind-protect auto")),
        ] {
            let reply = lab
                .call(
                    "kcc_dns_write",
                    json!({"host":"lab-1","op":"rebind_protect","value":mode}),
                    false,
                )
                .await?;

            assert_eq!(reply.error(), None, "{mode}: {reply:?}");
            assert_eq!(reply.value()?.get("applied"), Some(&json!(true)), "{mode}");
            let running = lab.router("lab-1")?.running_config_text();
            match expected {
                Some(line) => assert!(running.contains(line), "{mode}: {running}"),
                None => assert!(!running.contains("rebind-protect"), "{mode}: {running}"),
            }
        }
        let before = lab.router("lab-1")?.running_config_text();

        let unknown = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"rebind_protect","value":"loose"}),
                false,
            )
            .await?;

        assert_eq!(unknown.error(), Some("invalid_arguments"), "{unknown:?}");
        assert_eq!(lab.router("lab-1")?.running_config_text(), before);
        lab.stop().await
    }
}
