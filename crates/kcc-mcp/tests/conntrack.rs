//! `kcc_nat_read` `conntrack_ipv4` and `conntrack_ipv6`: the router's text table as typed
//! rows, paged by cursor like the NAT sessions, with the unread-line count, and an unknown
//! table refused.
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

    /// The real-shape IPv6 answer of a KN-1811 on 5.1.10, on documentation addresses.
    const CAPTURED: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-conntrack.json");

    async fn lab() -> TestResult<Lab> {
        let table: Value = serde_json::from_str(CAPTURED)?;
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("ipv6/conntrack", table)
            .reached_directly()
            .build()?;
        Lab::start(vec![("lab-1", fake)], admin()).await
    }

    #[tokio::test]
    async fn the_ipv6_table_is_read_and_paged_by_cursor() -> TestResult {
        let lab = lab().await?;

        let whole = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv6"}),
                false,
            )
            .await?;
        let value = whole.value()?;
        assert_eq!(value.pointer("/value/total"), Some(&json!(5_u8)), "{value}");
        assert_eq!(
            value.pointer("/value/unread"),
            Some(&json!(0_u8)),
            "{value}"
        );
        assert_eq!(
            value
                .pointer("/value/rows")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(5_usize)
        );

        let head = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv6","limit":2_u8}),
                false,
            )
            .await?;
        let first = head.value()?;
        assert_eq!(
            first
                .pointer("/value/rows")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(2_usize),
            "{first}"
        );
        assert_eq!(first.get("next_cursor"), Some(&json!("2")), "{first}");

        let tail = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv6","cursor":"4","limit":2_u8}),
                false,
            )
            .await?;
        let rest = tail.value()?;
        assert_eq!(
            rest.pointer("/value/rows")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1_usize),
            "{rest}"
        );
        assert_eq!(rest.get("next_cursor"), None, "{rest}");
        lab.stop().await
    }

    #[tokio::test]
    async fn an_unknown_table_is_refused_and_the_read_sends_no_write() -> TestResult {
        let lab = lab().await?;
        let refused = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv5"}),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("invalid_arguments"), "{refused:?}");

        drop(
            lab.call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv6"}),
                false,
            )
            .await?,
        );
        let writes = lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter(|record| record.command().is_some())
            .count();
        assert_eq!(writes, 0);
        lab.stop().await
    }

    /// A table larger than the answer kcc reads (8 MiB) is said to be too large, not reported as
    /// an internal failure.
    #[tokio::test]
    async fn a_table_over_the_response_cap_is_said_to_be_too_large() -> TestResult {
        let line = "tcp 6 src=2001:db8::1 dst=2001:db8::2 sport=1 dport=2 packets=1 bytes=1\n";
        let table = json!({"ipv6": line.repeat(
            9_usize
                .saturating_mul(1024)
                .saturating_mul(1024)
                .div_euclid(line.len())
                .saturating_add(1),
        )});
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("ipv6/conntrack", table)
            .reached_directly()
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let reply = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"conntrack_ipv6"}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), Some("response_too_large"), "{reply:?}");
        lab.stop().await
    }
}
