//! `kcc_system_write` and `kcc_system_read` for the system options: a setting applied and
//! read back, its return to the router's default, the refusals before anything is sent and
//! the permission of a destructive button handler.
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

    /// The parser lines `lab-1` received: what was sent to change the router, apart from the
    /// sign-in and the reads that open every call.
    fn commands(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .collect())
    }

    /// A lab of one fake router `lab-1`.
    async fn lab() -> TestResult<Lab> {
        Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await
    }

    /// One `kcc_system_write` of `arguments` on `lab-1`.
    async fn write(lab: &Lab, arguments: Value) -> TestResult<super::lab::Reply> {
        let mut call = arguments;
        if let Some(members) = call.as_object_mut() {
            drop(members.insert("host".to_owned(), json!("lab-1")));
        }
        lab.call("kcc_system_write", call, false).await
    }

    #[tokio::test]
    async fn the_indicators_say_when_the_power_mode_could_not_be_read() -> TestResult {
        let faults = FaultInjection::default().fail_read_matching("running-config", 100);
        let router = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;

        let read = lab
            .call(
                "kcc_system_read",
                json!({"host": "lab-1", "op": "indicators"}),
                false,
            )
            .await?;

        assert_eq!(read.error(), None, "{read:?}");
        assert_eq!(
            read.value()?.pointer("/value/power_read_failed"),
            Some(&json!(true))
        );
        drop(lab);
        Ok(())
    }

    #[tokio::test]
    async fn an_option_is_applied_read_back_and_returned_to_the_default() -> TestResult {
        let lab = lab().await?;

        let set = write(
            &lab,
            json!({"op": "conntrack_lockout_duration", "count": 90_u32}),
        )
        .await?;
        assert_eq!(set.error(), None, "{set:?}");
        assert_eq!(set.value()?.get("unsaved"), Some(&json!(true)));
        let read = lab
            .call(
                "kcc_system_read",
                json!({"host": "lab-1", "op": "conntrack"}),
                false,
            )
            .await?;
        assert_eq!(
            read.value()?.pointer("/value/limits/lockout/duration"),
            Some(&json!(90_u32))
        );

        let reset = write(
            &lab,
            json!({"op": "conntrack_lockout_duration", "reset": true}),
        )
        .await?;
        assert_eq!(reset.error(), None, "{reset:?}");
        let after = lab
            .call(
                "kcc_system_read",
                json!({"host": "lab-1", "op": "conntrack"}),
                false,
            )
            .await?;
        assert_eq!(
            after.value()?.pointer("/value/limits/lockout/duration"),
            Some(&Value::Null),
            "the limit is no longer configured"
        );
        let again = write(
            &lab,
            json!({"op": "conntrack_lockout_duration", "reset": true}),
        )
        .await?;
        assert_eq!(
            again.error(),
            Some("validation_failed"),
            "nothing left to remove"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_refused_call_sends_nothing() -> TestResult {
        let lab = lab().await?;
        let before = commands(&lab)?;
        let config = lab.router("lab-1")?.running_config_text();
        for (arguments, error) in [
            (json!({"op": "cdn", "reset": true}), "invalid_arguments"),
            (
                json!({"op": "conntrack_max_entries", "reset": true}),
                "invalid_arguments",
            ),
            (
                json!({"op": "caption", "value": "bespoke"}),
                "invalid_arguments",
            ),
            (
                json!({"op": "conntrack_max_entries", "count": 0_u32}),
                "validation_failed",
            ),
            (json!({"op": "conntrack_max_entries"}), "invalid_arguments"),
            (json!({"op": "zram", "count": 0_u32}), "validation_failed"),
            (
                json!({"op": "usb_mode", "name": "usb.unlisted", "enabled": true, "confirm": true}),
                "validation_failed",
            ),
        ] {
            let reply = write(&lab, arguments.clone()).await?;
            assert_eq!(reply.error(), Some(error), "{arguments}: {reply:?}");
        }
        assert_eq!(commands(&lab)?, before, "no line sent for a refusal");
        assert_eq!(lab.router("lab-1")?.running_config_text(), config);
        lab.stop().await
    }

    #[tokio::test]
    async fn a_usb_change_needs_the_confirmation() -> TestResult {
        let lab = lab().await?;
        let pairs = json!({"op": "usb_mode", "name": "usb.synthetic_3", "enabled": true});

        let asked = write(&lab, pairs.clone()).await?;
        assert_eq!(asked.error(), Some("confirm_required"));

        let mut confirmed = pairs;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let done = write(&lab, confirmed).await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("system set usb.synthetic_3 1")
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_handler_that_restarts_the_router_needs_the_destructive_switch() -> TestResult {
        let lab = Lab::start_with_destructive(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
            false,
        )
        .await?;
        let before = commands(&lab)?;

        let reply = write(
            &lab,
            json!({"op": "button", "name": "FN1", "action": "hold", "value": "Reboot", "confirm": true}),
        )
        .await?;

        assert_eq!(reply.error(), Some("destructive_disabled"), "{reply:?}");
        assert_eq!(commands(&lab)?, before, "nothing sent");
        let plain = write(
            &lab,
            json!({"op": "button", "name": "FN1", "action": "hold", "value": "WifiToggle"}),
        )
        .await?;
        assert_eq!(plain.error(), None, "{plain:?}");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_handler_that_restarts_the_router_needs_the_confirmation() -> TestResult {
        let lab = lab().await?;
        let before = commands(&lab)?;
        let unconfirmed = write(
            &lab,
            json!({"op": "button", "name": "FN1", "action": "hold", "value": "Reboot"}),
        )
        .await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert_eq!(commands(&lab)?, before, "nothing sent");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_port_link_setting_names_one_port_and_returns_to_the_default() -> TestResult {
        let lab = lab().await?;
        let call = async |arguments: Value| -> TestResult<super::lab::Reply> {
            lab.call("kcc_interfaces_write", arguments, false).await
        };
        let speed =
            json!({"host": "lab-1", "op": "speed", "name": "GigabitEthernet0/1", "value": "100"});

        let asked = call(speed.clone()).await?;
        assert_eq!(
            asked.error(),
            Some("confirm_required"),
            "a link change is a management change"
        );
        let mut confirmed = speed;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let done = call(confirmed).await?;
        assert_eq!(done.error(), None, "{done:?}");
        let text = lab.router("lab-1")?.running_config_text();
        assert!(text.contains("speed 100"), "{text}");
        assert!(!text.contains("GigabitEthernet0/0\n speed"), "{text}");

        let reset = call(json!({
            "host": "lab-1", "op": "speed", "name": "GigabitEthernet0/1", "reset": true, "confirm": true
        }))
        .await?;
        assert_eq!(reset.error(), None, "{reset:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("speed 100")
        );
        let bad = call(json!({
            "host": "lab-1", "op": "speed", "name": "GigabitEthernet0/1", "value": "9000", "confirm": true
        }))
        .await?;
        assert_eq!(bad.error(), Some("invalid_arguments"));
        let not_a_port = call(json!({
            "host": "lab-1", "op": "duplex", "name": "Bridge0", "value": "full", "confirm": true
        }))
        .await?;
        assert_eq!(not_a_port.error(), Some("validation_failed"));
        lab.stop().await
    }
}
