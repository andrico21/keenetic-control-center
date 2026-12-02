//! `kcc_routing_write` and `kcc_nat_write` removals on the rows a 5.1.10 router keeps.
//!
//! A route, a port forward and a translated interface are removed by their key, and a key
//! the router does not list is `validation_failed` with nothing sent.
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

    /// A lab of one fake `lab-1` with the running configuration `lines`.
    async fn lab(lines: &[&str]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The removals the fake router received.
    fn removals(lab: &Lab) -> TestResult<usize> {
        Ok(lab
            .router("lab-1")?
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
            .count())
    }

    /// The route removal of `gateway` on `ISP`.
    fn route(gateway: &str) -> Value {
        json!({"host":"lab-1","op":"ipv4_route","destination":"198.51.100.0",
            "mask":"255.255.255.0","gateway":gateway,"interface":"ISP","remove":true})
    }

    /// Todo 33: a route the router keeps (with `auto`, `reject` and a note) is removed by
    /// its key; a gateway the router does not list is `validation_failed`, sending nothing.
    #[tokio::test]
    async fn a_route_is_removed_by_its_key_and_an_unlisted_one_is_refused() -> TestResult {
        let kept = "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP auto reject text-9";
        let lab = lab(&[kept]).await?;

        let refused = lab
            .call("kcc_routing_write", route("192.0.2.253"), false)
            .await?;

        assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
        assert_eq!(removals(&lab)?, 0, "nothing sent");
        assert!(lab.router("lab-1")?.running_config_text().contains(kept));
        let removed = lab
            .call("kcc_routing_write", route("192.0.2.254"), false)
            .await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("ip route 198.51.100.0")
        );
        lab.stop().await
    }

    /// Todo 33: a forward and a translated interface the router lists are removed, and
    /// ones it does not list are `validation_failed`, sending nothing.
    #[tokio::test]
    async fn a_forward_and_an_interface_are_removed_by_their_key_and_unlisted_ones_are_refused()
    -> TestResult {
        let lab = lab(&[
            "ip static tcp ISP 8443 192.0.2.44 443 text-1",
            "ip nat Bridge0",
        ])
        .await?;
        let forward = |port: u16| {
            json!({"host":"lab-1","op":"forward","interface":"ISP","protocol":"tcp","port":port,
                "address":"192.0.2.44","to_port":443_u16,"remove":true})
        };
        let interface =
            |name: &str| json!({"host":"lab-1","op":"interface","interface":name,"remove":true});

        for call in [forward(9443), interface("Bridge1")] {
            let reply = lab.call("kcc_nat_write", call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{call}: {reply:?}"
            );
        }

        assert_eq!(removals(&lab)?, 0, "nothing sent");
        for call in [forward(8443), interface("Bridge0")] {
            let reply = lab.call("kcc_nat_write", call.clone(), false).await?;
            assert_eq!(reply.error(), None, "{call}: {reply:?}");
        }
        let running = lab.router("lab-1")?.running_config_text();
        assert!(!running.contains("ip static"), "{running}");
        assert!(!running.contains("ip nat Bridge0"), "{running}");
        lab.stop().await
    }
}
