//! System option tools where a lost safe default or a missed gate would hurt.
//!
//! A port link change on a router whose bridge lists only VLANs, a button handler that
//! restarts the router in any letter case, a name in another letter case than the router
//! lists, a change that waits for a restart, and a connection table too small to work.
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
    use kcc_app::permissions::built_in_roles;
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_testkit::{
        FakeRouter, FakeRouterBuilder, bracket::Recovery, model::Profile, vlan_ports,
    };
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The parser lines `lab-1` received after its first `before` writes.
    fn commands(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .collect())
    }

    /// One call of `tool` on `lab-1`.
    async fn call(lab: &Lab, tool: &str, arguments: Value) -> TestResult<super::lab::Reply> {
        let mut with_host = arguments;
        if let Some(members) = with_host.as_object_mut() {
            drop(members.insert("host".to_owned(), json!("lab-1")));
        }
        lab.call(tool, with_host, false).await
    }

    /// A router that lists the destructive handlers in lower and upper case.
    fn lists_handlers_in_other_cases() -> FakeRouterBuilder {
        let handler =
            json!({"protected": true, "short_description": "Synthetic.", "switch_related": false});
        FakeRouter::builder(Profile::default()).show_fixture(
            "button/handlers",
            json!({"handler": {"reboot": handler, "FACTORYRESET": handler}}),
        )
    }

    /// A link change of a port that sits behind a VLAN asks for the confirmation and runs in
    /// the recovery timer, whichever spelling names the port.
    #[tokio::test]
    async fn a_port_speed_runs_in_the_timer_when_the_bridge_lists_only_vlans() -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", vlan_ports::listing())
            .faults(vlan_ports::faults())
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let [arm, disarm] = Recovery::for_mode("router").lines();

        for spelling in ["2", "GigabitEthernet0/2"] {
            let before = commands(&lab)?.len();
            let arguments = json!({"op": "speed", "name": spelling, "value": "100"});
            let asked = call(&lab, "kcc_interfaces_write", arguments.clone()).await?;
            assert_eq!(asked.error(), Some("confirm_required"), "{spelling}");
            assert_eq!(commands(&lab)?.len(), before, "{spelling}: nothing sent");

            let mut confirmed = arguments;
            if let Some(members) = confirmed.as_object_mut() {
                drop(members.insert("confirm".to_owned(), json!(true)));
            }
            let done = call(&lab, "kcc_interfaces_write", confirmed).await?;
            assert_eq!(done.error(), None, "{spelling}: {done:?}");
            let sent: Vec<String> = commands(&lab)?.into_iter().skip(before).collect();
            assert_eq!(
                sent.first().map(String::as_str),
                Some(arm),
                "{spelling}: {sent:?}"
            );
            assert_eq!(
                sent.last().map(String::as_str),
                Some(disarm),
                "{spelling}: {sent:?}"
            );
            assert!(
                sent.iter()
                    .any(|line| line == "interface GigabitEthernet0/2 speed 100"),
                "{spelling}: {sent:?}"
            );
        }
        lab.stop().await
    }

    /// A destructive handler is destructive in any letter case: an operator is refused, and
    /// an administrator needs the server's destructive switch.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_handler_that_restarts_the_router_is_destructive_in_any_letter_case() -> TestResult {
        let operator = built_in_roles()
            .into_iter()
            .find(|role| role.name == "operator")
            .ok_or("no built-in operator role")?;
        let as_operator = Lab::start(
            vec![("lab-1", lists_handlers_in_other_cases().build()?)],
            operator,
        )
        .await?;
        let switch_off = Lab::start_with_destructive(
            vec![("lab-1", lists_handlers_in_other_cases().build()?)],
            admin(),
            false,
        )
        .await?;

        for handler in ["reboot", "FACTORYRESET"] {
            let arguments = json!({
                "op": "button", "name": "FN1", "action": "hold", "value": handler, "confirm": true
            });
            let before = commands(&as_operator)?;
            let forbidden = call(&as_operator, "kcc_system_write", arguments.clone()).await?;
            assert_eq!(
                forbidden.error(),
                Some("forbidden"),
                "{handler}: {forbidden:?}"
            );
            assert_eq!(commands(&as_operator)?, before, "{handler}: nothing sent");

            let off_before = commands(&switch_off)?;
            let disabled = call(&switch_off, "kcc_system_write", arguments).await?;
            assert_eq!(
                disabled.error(),
                Some("destructive_disabled"),
                "{handler}: {disabled:?}"
            );
            assert_eq!(
                commands(&switch_off)?,
                off_before,
                "{handler}: nothing sent"
            );
        }
        as_operator.stop().await?;
        switch_off.stop().await
    }

    /// A name that the router lists in another letter case than typed is refused before
    /// anything is sent, and so is a connection table below the floor.
    #[tokio::test]
    async fn a_name_in_another_letter_case_and_a_tiny_table_are_refused_unsent() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let before = commands(&lab)?;

        for arguments in [
            json!({"op": "led", "name": "fn_1", "value": "BackupWan"}),
            json!({"op": "button", "name": "FN1", "action": "hold", "value": "wifitoggle"}),
            json!({"op": "conntrack_max_entries", "count": 100_u32}),
        ] {
            let reply = call(&lab, "kcc_system_write", arguments.clone()).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{arguments}: {reply:?}"
            );
        }

        assert_eq!(commands(&lab)?, before, "nothing sent");
        lab.stop().await
    }

    /// The CDN mode, zRAM and the accelerator apply after a restart: the result says so, and
    /// no restart is sent. A setting that applies at once says nothing of the kind.
    #[tokio::test]
    async fn a_setting_that_waits_for_a_restart_says_so_and_never_restarts_the_router() -> TestResult
    {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let notice = tr(Locale::En, keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE, None);

        for arguments in [
            json!({"op": "cdn", "value": "non-local"}),
            json!({"op": "zram", "count": 64_u32}),
            json!({"op": "accelerator", "name": "hardware"}),
        ] {
            let reply = call(&lab, "kcc_system_write", arguments.clone()).await?;
            let value = reply.value()?;
            assert_eq!(
                value.get("restart_required"),
                Some(&json!(true)),
                "{arguments}: {value}"
            );
            assert_eq!(value.get("notice"), Some(&json!(notice)), "{arguments}");
        }
        let at_once = call(
            &lab,
            "kcc_system_write",
            json!({"op": "conntrack_lockout_duration", "count": 90_u32}),
        )
        .await?;
        assert_eq!(at_once.value()?.get("restart_required"), None);
        assert!(
            commands(&lab)?
                .iter()
                .all(|line| !line.contains("reboot") && !line.contains("system mode")),
            "kcc never restarts the router"
        );
        lab.stop().await
    }
}
