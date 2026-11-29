//! `kcc_dns_write` on the DNS rows a 5.1.10 router keeps.
//!
//! An HTTPS upstream added and verified, servers removed by their key, a removal the router
//! ignores reported.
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
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// A DNS-over-HTTPS resolver of the tests.
    const URL: &str = "https://doh-1.example.invalid/dns-query";

    /// A lab of one fake `lab-1` with `faults` and the running configuration `lines`.
    async fn lab(faults: FaultInjection, lines: &[&str]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// Todo 25: an HTTPS upstream the router keeps as a `{url}` row is applied (it was
    /// `verification_failed` on such a router).
    #[tokio::test]
    async fn a_doh_server_on_the_router_row_shape_is_applied() -> TestResult {
        let lab = lab(FaultInjection::default(), &[]).await?;

        let reply = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"https_upstream","value":URL}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), None, "{reply:?}");
        assert_eq!(reply.value()?.get("applied"), Some(&json!(true)));
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains(&format!("dns-proxy https upstream {URL}")),
            "{running}"
        );
        lab.stop().await
    }

    /// Todo 25: `remove` takes each server off by its key; another row of the same
    /// address stays, and `remove` on another operation is refused.
    #[tokio::test]
    async fn servers_are_removed_by_their_key() -> TestResult {
        let lab = lab(
            FaultInjection::default(),
            &[
                "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm",
                "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid",
                "ip name-server 198.51.100.54 \"\" on ISP",
                "ip name-server 198.51.100.54 \"\" on Bridge0",
            ],
        )
        .await?;
        let calls: [Value; 3] = [
            json!({"host":"lab-1","op":"https_upstream","value":URL,"remove":true}),
            json!({"host":"lab-1","op":"tls_upstream","address":"192.0.2.67","number":853_u16,
                "remove":true}),
            json!({"host":"lab-1","op":"name_server","address":"198.51.100.54","name":"",
                "interface":"ISP","remove":true}),
        ];
        for call in calls {
            let reply = lab.call("kcc_dns_write", call.clone(), false).await?;
            assert_eq!(reply.error(), None, "{call}: {reply:?}");
            assert_eq!(reply.value()?.get("applied"), Some(&json!(true)), "{call}");
        }
        let running = lab.router("lab-1")?.running_config_text();
        assert!(!running.contains("https upstream"), "{running}");
        assert!(!running.contains("tls upstream"), "{running}");
        assert!(!running.contains("\"\" on ISP"), "{running}");
        assert!(running.contains("\"\" on Bridge0"), "{running}");
        let refused = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"static_host","name":"nas.lan",
                    "address":"192.0.2.40","remove":true}),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("invalid_arguments"), "{refused:?}");
        lab.stop().await
    }

    /// Todo 25: `tls_upstream` without `number` gets the router's default port, 853.
    ///
    /// On a router that ignores the write, the address held on port 1853 is now
    /// `verification_failed` (it was applied).
    #[tokio::test]
    async fn a_dot_server_without_a_port_beside_another_port_is_verification_failed() -> TestResult
    {
        let lab = lab(
            FaultInjection::default().silent_noop_path("parse"),
            &["dns-proxy tls upstream 192.0.2.67 1853"],
        )
        .await?;

        let reply = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"tls_upstream","address":"192.0.2.67"}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), Some("verification_failed"), "{reply:?}");
        lab.stop().await
    }

    /// Todo 25: `remove` of a server the router does not list is `validation_failed`.
    ///
    /// Nothing is sent (it was applied). The cases are an unknown address, and a plain
    /// server whose address the router lists only on an interface.
    #[tokio::test]
    async fn removing_a_server_the_router_does_not_list_is_refused() -> TestResult {
        let bound = "ip name-server 198.51.100.54 \"\" on ISP";
        let lab = lab(FaultInjection::default(), &[bound]).await?;

        for address in ["192.0.2.99", "198.51.100.54"] {
            let call = json!({"host":"lab-1","op":"name_server","address":address,"remove":true});
            let reply = lab.call("kcc_dns_write", call, false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{address}: {reply:?}"
            );
        }

        let router = lab.router("lab-1")?;
        let removals = router
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| line.starts_with("no "))
            .count();
        assert_eq!(removals, 0, "nothing sent");
        assert!(router.running_config_text().contains(bound));
        lab.stop().await
    }

    /// Todo 25: a removal the router acknowledges but does not apply is
    /// `verification_failed`.
    #[tokio::test]
    async fn a_removal_the_router_ignores_is_verification_failed() -> TestResult {
        let lab = lab(
            FaultInjection::default().silent_noop_path("parse"),
            &["ip name-server 192.0.2.53"],
        )
        .await?;

        let reply = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"name_server","address":"192.0.2.53","remove":true}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), Some("verification_failed"), "{reply:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("ip name-server 192.0.2.53")
        );
        lab.stop().await
    }
}
