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
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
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

    /// The IPv4 rows the route tests configure: one network through two gateways on `ISP`,
    /// and the first gateway on `Bridge0`.
    const V4_ROWS: [&str; 3] = [
        "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.253 ISP",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.254 Bridge0",
    ];

    /// The IPv6 rows, in the same arrangement.
    const V6_ROWS: [&str; 3] = [
        "ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
        "ipv6 route 2001:db8:7::/64 ISP 2001:db8::2",
        "ipv6 route 2001:db8:7::/64 Bridge0 2001:db8::1",
    ];

    /// The removal of the route of `family` (`ipv4_route` or `ipv6_route`) naming the
    /// network and the `members` (`gateway`, `interface`) given.
    fn removal(family: &str, members: &[(&str, &str)]) -> Value {
        let mut call = if family == "ipv4_route" {
            json!({"host":"lab-1","op":family,"destination":"198.51.100.0",
                "mask":"255.255.255.0","remove":true})
        } else {
            json!({"host":"lab-1","op":family,"destination":"2001:db8:7::/64","remove":true})
        };
        for (name, value) in members {
            if let Some(fields) = call.as_object_mut() {
                drop(fields.insert((*name).to_owned(), json!(value)));
            }
        }
        call
    }

    /// Stack review S2: a route key names one row or the removal is refused.
    ///
    /// A key that names more than one route is `validation_failed` with nothing sent, in
    /// both families; the full key removes exactly one row, and a partial key that names
    /// one row removes that row.
    #[tokio::test]
    async fn a_route_key_names_one_row_or_is_refused() -> TestResult {
        let lab = lab(&[]).await?;
        for line in V4_ROWS.iter().chain(&V6_ROWS) {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        for (family, members) in [
            ("ipv4_route", vec![("interface", "ISP")]),
            ("ipv4_route", vec![]),
            ("ipv4_route", vec![("gateway", "192.0.2.254")]),
            ("ipv6_route", vec![("interface", "ISP")]),
            ("ipv6_route", vec![]),
            ("ipv6_route", vec![("gateway", "2001:db8::1")]),
        ] {
            let call = removal(family, &members);
            let refused = lab.call("kcc_routing_write", call.clone(), false).await?;
            assert_eq!(
                refused.error(),
                Some("validation_failed"),
                "{call}: {refused:?}"
            );
        }
        assert_eq!(removals(&lab)?, 0, "nothing sent");
        for (family, members) in [
            (
                "ipv4_route",
                vec![("gateway", "192.0.2.254"), ("interface", "ISP")],
            ),
            ("ipv4_route", vec![("gateway", "192.0.2.253")]),
            (
                "ipv6_route",
                vec![("gateway", "2001:db8::1"), ("interface", "ISP")],
            ),
            ("ipv6_route", vec![("gateway", "2001:db8::2")]),
        ] {
            let call = removal(family, &members);
            let removed = lab.call("kcc_routing_write", call.clone(), false).await?;
            assert_eq!(removed.error(), None, "{call}: {removed:?}");
        }
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains(V4_ROWS[2]) && running.contains(V6_ROWS[2]),
            "{running}"
        );
        for line in [V4_ROWS[0], V4_ROWS[1], V6_ROWS[0], V6_ROWS[1]] {
            assert!(!running.contains(line), "{line} is gone: {running}");
        }
        lab.stop().await
    }

    /// A route on another network, named by its interface only: the words of that line are
    /// not the first words of the row's line.
    const V4_OTHER: &str = "ip route 203.0.113.0 255.255.255.0 192.0.2.7 Bridge1";

    /// Stack review S2: a removal by a unique partial key that the router acknowledges and
    /// does not apply is an error, never a success, and the row stays.
    ///
    /// Keys that are the first words of their row's line (a gateway on IPv4, an interface on
    /// IPv6) and keys that are not (an interface on IPv4, a gateway on IPv6) are tried.
    #[tokio::test]
    async fn a_partial_route_key_the_router_ignores_is_not_applied() -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default().silent_noop_path("parse"))
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in V4_ROWS.iter().chain(&V6_ROWS).chain(&[V4_OTHER]) {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        let other = json!({"host":"lab-1","op":"ipv4_route","destination":"203.0.113.0",
            "mask":"255.255.255.0","interface":"Bridge1","remove":true});

        for call in [
            removal("ipv4_route", &[("gateway", "192.0.2.253")]),
            removal("ipv6_route", &[("gateway", "2001:db8::2")]),
            removal("ipv6_route", &[("interface", "Bridge0")]),
            other,
        ] {
            let ignored = lab.call("kcc_routing_write", call.clone(), false).await?;
            assert!(ignored.error().is_some(), "{call}: {ignored:?}");
        }

        let running = lab.router("lab-1")?.running_config_text();
        for line in [V4_ROWS[1], V4_OTHER, V6_ROWS[1], V6_ROWS[2]] {
            assert!(running.contains(line), "{line} stays: {running}");
        }
        lab.stop().await
    }
}
