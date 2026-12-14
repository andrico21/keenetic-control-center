//! `kcc_firewall_write` and `kcc_nat_write` on IPv6: rules, bindings and pinholes added and
//! removed through the planners the Web and the CLI use, the management binding asking for
//! confirmation, and the IPv6 reads.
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
        let fake = FakeRouter::builder(Profile::default())
            .reached_directly()
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The write calls the router received that name `needle`.
    fn sent(lab: &Lab, needle: &str) -> TestResult<usize> {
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
            .filter(|line| line.contains(needle))
            .count())
    }

    /// The rule call: a TCP rule from a prefix to one host and port.
    fn rule(remove: bool) -> Value {
        json!({"host":"lab-1","op":"ipv6_rule","acl":"McpAcl","protocol":"tcp",
            "source":"2001:db8::/32","destination":"2001:db8::1","port":443_u16,"remove":remove})
    }

    #[tokio::test]
    async fn an_ipv6_rule_is_added_and_removed_through_the_domain_read_back() -> TestResult {
        let lab = lab(&[]).await?;

        let added = lab.call("kcc_firewall_write", rule(false), false).await?;
        assert_eq!(
            added.value()?.get("unsaved"),
            Some(&json!(true)),
            "{added:?}"
        );
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains("permit tcp 2001:db8::/32 host 2001:db8::1 port eq 443"),
            "{running}"
        );
        let read = lab
            .call(
                "kcc_firewall_read",
                json!({"host":"lab-1","op":"ipv6_access_lists"}),
                false,
            )
            .await?;
        assert!(read.value()?.to_string().contains("McpAcl"), "{read:?}");

        let again = lab.call("kcc_firewall_write", rule(false), false).await?;
        assert_eq!(
            again.error(),
            Some("validation_failed"),
            "a rule listed twice: {again:?}"
        );

        let removed = lab.call("kcc_firewall_write", rule(true), false).await?;
        assert_eq!(
            removed.value()?.get("unsaved"),
            Some(&json!(true)),
            "{removed:?}"
        );
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("2001:db8::/32")
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_malformed_ipv6_rule_is_a_validation_failure_with_nothing_sent() -> TestResult {
        let lab = lab(&[]).await?;
        for (field, value) in [
            ("source", json!("2001:db8::1; reboot")),
            ("destination", json!("2001:db8::/129")),
            ("acl", json!("bad name")),
        ] {
            let mut call = rule(false);
            drop(
                call.as_object_mut()
                    .ok_or("object")?
                    .insert(field.to_owned(), value),
            );
            let reply = lab.call("kcc_firewall_write", call, false).await?;
            assert!(
                matches!(
                    reply.error(),
                    Some("validation_failed" | "invalid_arguments")
                ),
                "{field}: {reply:?}"
            );
        }
        assert_eq!(sent(&lab, "McpAcl")?, 0, "a refused rule was sent");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_binding_on_the_segment_kcc_uses_asks_for_confirmation() -> TestResult {
        let lab = lab(&["ipv6 access-list McpAcl permit tcp any any port eq 80"]).await?;
        let call = |interface: &str, remove: bool| json!({"host":"lab-1","op":"ipv6_binding","acl":"McpAcl","interface":interface,"remove":remove});

        let own = lab
            .call("kcc_firewall_write", call("Bridge0", false), false)
            .await?;
        assert_eq!(own.error(), Some("confirm_required"), "{own:?}");
        assert_eq!(
            sent(&lab, "ipv6 access-group")?,
            0,
            "sent before the confirmation"
        );

        let other = lab
            .call("kcc_firewall_write", call("ISP", false), false)
            .await?;
        assert_eq!(
            other.value()?.get("unsaved"),
            Some(&json!(true)),
            "{other:?}"
        );
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("ipv6 access-group McpAcl in")
        );
        let off = lab
            .call("kcc_firewall_write", call("ISP", true), false)
            .await?;
        assert_eq!(off.value()?.get("unsaved"), Some(&json!(true)), "{off:?}");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_pinhole_is_opened_listed_and_closed() -> TestResult {
        let lab = lab(&[]).await?;
        let call = |remove: bool| {
            json!({"host":"lab-1","op":"ipv6_pinhole","mac":"02:00:00:00:00:01","protocol":"tcp",
                "interface":"ISP","port":443_u16,"remove":remove})
        };

        let opened = lab.call("kcc_nat_write", call(false), false).await?;
        assert_eq!(
            opened.value()?.get("unsaved"),
            Some(&json!(true)),
            "{opened:?}"
        );
        let read = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"ipv6_pinholes"}),
                false,
            )
            .await?;
        assert!(
            read.value()?.to_string().contains("02:00:00:00:00:01"),
            "{read:?}"
        );
        let twice = lab.call("kcc_nat_write", call(false), false).await?;
        assert_eq!(twice.error(), Some("validation_failed"), "{twice:?}");

        let closed = lab.call("kcc_nat_write", call(true), false).await?;
        assert_eq!(
            closed.value()?.get("unsaved"),
            Some(&json!(true)),
            "{closed:?}"
        );
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("02:00:00:00:00:01")
        );
        let bad = lab
            .call(
                "kcc_nat_write",
                json!({"host":"lab-1","op":"ipv6_pinhole","mac":"02:00:00:00:00","remove":false}),
                false,
            )
            .await?;
        assert_eq!(bad.error(), Some("validation_failed"), "{bad:?}");
        lab.stop().await
    }
}
