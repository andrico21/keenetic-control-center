//! `kcc_monitor_write` and the capture reads of `kcc_diagnostics_read`: a capture rule needs the destructive permission
//! and `confirm`, never starts the capture, and a start is refused while nothing bounds the
//! capture; the cable test is a management change; a hostile value reaches no router.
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
    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, Reply, TestResult, admin};

    /// A lab with one router and the destructive switch as given.
    async fn start(role: Role, destructive: bool) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        Lab::start_with_destructive(vec![("lab-1", fake)], role, destructive).await
    }

    /// One write of `kcc_monitor_write` on `lab-1`; `fields` are the rule's fields.
    async fn write(
        lab: &Lab,
        op: &str,
        name: &str,
        fields: Value,
        confirm: bool,
    ) -> TestResult<Reply> {
        let mut arguments = json!({"host": "lab-1", "op": op, "name": name, "confirm": confirm});
        if let (Some(into), Some(from)) = (arguments.as_object_mut(), fields.as_object()) {
            into.extend(from.clone());
        }
        lab.call("kcc_monitor_write", arguments, false).await
    }

    /// The running configuration of `lab-1`.
    fn running(lab: &Lab) -> TestResult<String> {
        Ok(lab.router("lab-1")?.running_config_text())
    }

    /// A role that reads and writes but may not take destructive changes.
    fn writer() -> Role {
        Role::new(
            "writer".to_owned(),
            [Permission::Read, Permission::Write],
            vec!["*".to_owned()],
        )
    }

    /// A rule is set only with `confirm` and the destructive permission, never starts the
    /// capture, and is read back through the tool.
    #[tokio::test]
    async fn a_rule_needs_confirm_and_the_destructive_permission_and_never_starts_the_capture()
    -> TestResult {
        let lab = start(admin(), true).await?;
        let rule = json!({"timeout_ms": 60_000_u32, "max_frame_bytes": 1_500_u32, "filter": "tcp port 443"});

        let unconfirmed = write(&lab, "rule", "Bridge0", rule.clone(), false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert!(!running(&lab)?.contains("monitor capture"));

        let set = write(&lab, "rule", "Bridge0", rule, true).await?;
        assert_eq!(set.error(), None, "{set:?}");
        let configuration = running(&lab)?;
        assert!(configuration.contains("monitor capture interface Bridge0 timeout 60000"));
        assert!(configuration.contains("filter \"tcp port 443\""));
        assert!(!configuration.contains("monitor capture interface Bridge0 enable"));
        let read = lab
            .call(
                "kcc_diagnostics_read",
                json!({"host": "lab-1", "op": "rules"}),
                false,
            )
            .await?;
        assert_eq!(read.error(), None, "{read:?}");
        assert!(read.value()?.to_string().contains("Bridge0"));
        lab.stop().await
    }

    /// A writer without the destructive permission, and a server with the destructive switch
    /// off, change no capture and reach no router.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn without_the_destructive_permission_or_switch_no_capture_is_changed() -> TestResult {
        let rule = json!({"timeout_ms": 1_000_u32});
        let limited = start(writer(), true).await?;
        for op in ["rule", "start", "reset"] {
            let reply = write(&limited, op, "Bridge0", rule.clone(), true).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }
        assert!(!running(&limited)?.contains("monitor capture"));
        limited.stop().await?;

        let closed = start(admin(), false).await?;
        let reply = write(&closed, "rule", "Bridge0", rule, true).await?;
        assert_eq!(reply.error(), Some("destructive_disabled"), "{reply:?}");
        assert!(!running(&closed)?.contains("monitor capture"));
        closed.stop().await
    }

    /// Start is refused for a rule nothing bounds and for a second start, runs for a bounded
    /// rule, and Reset removes the sole rule.
    #[tokio::test]
    async fn a_start_needs_a_bounded_rule_and_a_reset_removes_it() -> TestResult {
        let lab = start(admin(), true).await?;
        let none = write(&lab, "start", "Bridge0", json!({}), true).await?;
        assert!(none.error().is_some(), "no rule: {none:?}");
        let unbounded = write(
            &lab,
            "rule",
            "Bridge0",
            json!({"max_frame_bytes": 1_500_u32}),
            true,
        )
        .await?;
        assert_eq!(unbounded.error(), None, "{unbounded:?}");
        let refused = write(&lab, "start", "Bridge0", json!({}), true).await?;
        assert!(refused.error().is_some(), "unbounded: {refused:?}");
        assert!(!running(&lab)?.contains(" enable"));

        let bounded = write(
            &lab,
            "rule",
            "Bridge0",
            json!({"timeout_ms": 5_000_u32}),
            true,
        )
        .await?;
        assert_eq!(bounded.error(), None, "{bounded:?}");
        let started = write(&lab, "start", "Bridge0", json!({}), true).await?;
        assert_eq!(started.error(), None, "{started:?}");
        let status = lab
            .call(
                "kcc_diagnostics_read",
                json!({"host": "lab-1", "op": "status"}),
                false,
            )
            .await?;
        assert!(
            status.value()?.to_string().contains("\"started\":true"),
            "{status:?}"
        );
        let again = write(&lab, "start", "Bridge0", json!({}), true).await?;
        assert!(again.error().is_some(), "{again:?}");

        let reset = write(&lab, "reset", "Bridge0", json!({}), true).await?;
        assert_eq!(reset.error(), None, "{reset:?}");
        assert!(!running(&lab)?.contains("monitor capture"));
        let gone = write(&lab, "reset", "Bridge0", json!({}), true).await?;
        assert!(gone.error().is_some(), "{gone:?}");
        lab.stop().await
    }

    /// A value that could end the word or start another command, a spelling the router does
    /// not list and an interface that is not a port reach no router.
    #[tokio::test]
    async fn hostile_and_unlisted_values_reach_no_router() -> TestResult {
        let lab = start(admin(), true).await?;
        for (op, name, extra) in [
            ("rule", "Bridge0", json!({"filter": "tcp\\\"; reset"})),
            ("rule", "Bridge0", json!({"timeout_ms": 0_u32})),
            ("rule", "bridge0", json!({"timeout_ms": 10_u32})),
            ("cable_test", "Bridge0", json!({})),
            ("cable_test", "gigabitethernet0/1", json!({})),
        ] {
            let reply = write(&lab, op, name, extra, true).await?;
            assert!(reply.error().is_some(), "{op} {name}: {reply:?}");
        }
        assert!(!running(&lab)?.contains("monitor capture"));
        let sent: Vec<String> = lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .collect();
        assert!(
            sent.iter()
                .all(|line| !line.starts_with("monitor") && !line.contains("cable-diagnostics")),
            "{sent:?}: the refusals are planned before any change"
        );
        lab.stop().await
    }

    /// The cable test is a management change: it needs `confirm`, and an Ethernet port listed
    /// by the router is tested.
    #[tokio::test]
    async fn a_cable_test_is_a_confirmed_management_change() -> TestResult {
        let lab = start(admin(), true).await?;
        let unconfirmed = write(&lab, "cable_test", "GigabitEthernet0/1", json!({}), false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        let tested = write(&lab, "cable_test", "GigabitEthernet0/1", json!({}), true).await?;
        assert_eq!(tested.error(), None, "{tested:?}");
        lab.stop().await
    }
}
