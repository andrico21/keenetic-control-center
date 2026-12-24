//! The `Diagnostics` permission on the MCP tools: `kcc_diagnostics_write` (ping, traceroute,
//! ...) and `kcc_monitor_write` (capture, cable test) are listed and callable only by a role
//! that holds it, are not read-only tools, and a refused call reaches no router.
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
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// A lab with one router and a session of `permissions`.
    async fn start(permissions: &[Permission]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let role = Role::new(
            "tester".to_owned(),
            permissions.iter().copied(),
            vec!["*".to_owned()],
        );
        Lab::start(vec![("lab-1", fake)], role).await
    }

    /// The ping every test starts.
    fn ping() -> serde_json::Value {
        json!({"host": "lab-1", "op": "ping", "arguments": {"host": "192.0.2.1"}})
    }

    /// A role without `Diagnostics` starts nothing.
    ///
    /// Reading alone, and reading with `Write` and `Destructive`, neither lists nor runs a
    /// diagnostic tool; nothing is sent to the router.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_role_without_diagnostics_starts_nothing() -> TestResult {
        for held in [
            &[Permission::Read][..],
            &[Permission::Read, Permission::Write, Permission::Destructive],
        ] {
            let lab = start(held).await?;
            let names = lab.tool_names().await?;
            for tool in ["kcc_diagnostics_write", "kcc_monitor_write"] {
                assert!(!names.contains(tool), "{held:?} lists {tool}");
            }
            assert!(
                names.contains("kcc_diagnostics_read"),
                "results stay readable"
            );
            let before = lab.requests("lab-1")?;
            let refused = lab.call("kcc_diagnostics_write", ping(), false).await;
            assert!(
                refused.is_err() || refused?.error().is_some(),
                "{held:?} started a diagnostic"
            );
            assert_eq!(
                lab.requests("lab-1")?,
                before,
                "{held:?} reached the router"
            );
            lab.stop().await?;
        }
        Ok(())
    }

    /// `Read` plus `Diagnostics` runs a ping and a cable test, but no capture.
    ///
    /// It lists both tools, runs a ping and a cable test (a confirmed management change), but a
    /// capture rule still needs the destructive permission; the diagnostic start is not
    /// announced as a read-only tool.
    #[tokio::test]
    async fn diagnostics_alone_runs_a_ping_and_a_cable_test_but_no_capture() -> TestResult {
        let lab = start(&[Permission::Read, Permission::Diagnostics]).await?;
        let listed = lab.client.list_all_tools().await?;
        let tool = listed
            .iter()
            .find(|candidate| candidate.name == "kcc_diagnostics_write")
            .ok_or("kcc_diagnostics_write is not listed")?;
        let hints = tool.annotations.as_ref().ok_or("no annotations")?;
        assert_eq!(hints.read_only_hint, Some(false), "a diagnostic start");
        let started = lab.call("kcc_diagnostics_write", ping(), false).await?;
        assert_eq!(started.error(), None, "{started:?}");
        let cable = lab
            .call(
                "kcc_monitor_write",
                json!({"host": "lab-1", "op": "cable_test", "name": "GigabitEthernet0/1", "confirm": true}),
                false,
            )
            .await?;
        assert_eq!(cable.error(), None, "{cable:?}");
        let rule = lab
            .call(
                "kcc_monitor_write",
                json!({"host": "lab-1", "op": "rule", "name": "Bridge0", "timeout_ms": 1_000_u32, "confirm": true}),
                false,
            )
            .await?;
        assert_eq!(rule.error(), Some("forbidden"), "{rule:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("monitor capture")
        );
        lab.stop().await
    }

    /// A role holding `Diagnostics` without `Read` is refused on every diagnostic operation.
    ///
    /// The Web and the CLI need `Read` with `Diagnostics`; over MCP the same pair is refused
    /// before anything is sent to the router.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn diagnostics_without_read_starts_nothing() -> TestResult {
        let monitor = |op: &str| json!({"host": "lab-1", "op": op, "name": "Bridge0", "timeout_ms": 1_000_u32, "confirm": true});
        let ping_like =
            |op: &str| json!({"host": "lab-1", "op": op, "arguments": {"host": "192.0.2.1"}});
        let calls = [
            ("kcc_diagnostics_write", ping_like("ping")),
            ("kcc_diagnostics_write", ping_like("ping6")),
            ("kcc_diagnostics_write", ping_like("traceroute")),
            ("kcc_diagnostics_write", ping_like("arping")),
            ("kcc_diagnostics_write", ping_like("iperf3")),
            ("kcc_monitor_write", monitor("cable_test")),
            ("kcc_monitor_write", monitor("rule")),
            ("kcc_monitor_write", monitor("start")),
            ("kcc_monitor_write", monitor("reset")),
        ];
        for held in [
            &[Permission::Diagnostics][..],
            &[Permission::Diagnostics, Permission::Write],
            &[
                Permission::Diagnostics,
                Permission::Write,
                Permission::Destructive,
            ],
        ] {
            let lab = start(held).await?;
            let before = lab.requests("lab-1")?;
            for (tool, arguments) in &calls {
                let refused = lab.call(tool, arguments.clone(), false).await;
                assert!(
                    refused.is_err() || refused?.error() == Some("forbidden"),
                    "{held:?} ran {tool} {arguments}"
                );
            }
            assert_eq!(
                lab.requests("lab-1")?,
                before,
                "{held:?} reached the router"
            );
            lab.stop().await?;
        }
        Ok(())
    }

    /// The administrator holds the permission and starts a diagnostic.
    #[tokio::test]
    async fn the_administrator_starts_a_diagnostic() -> TestResult {
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;
        let started = lab.call("kcc_diagnostics_write", ping(), false).await?;
        assert_eq!(started.error(), None, "{started:?}");
        lab.stop().await
    }
}
