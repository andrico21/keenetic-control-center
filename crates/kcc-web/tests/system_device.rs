//! The device page (`/system/device`) against the fake router: the maps it lists, a LED
//! changed and returned, the destructive permission of a button handler and the management
//! confirmation of a USB change.

#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::keys;
    use kcc_testkit::FaultInjection;

    use crate::support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::{en, en_with, form, text},
        web::Fixture,
    };

    /// The commands the router was sent since `before` that name `word`.
    fn sent(fixture: &Fixture, before: usize, word: &str) -> Vec<String> {
        commands_since(fixture, before)
            .into_iter()
            .filter(|command| command.contains(word))
            .collect()
    }

    #[tokio::test]
    async fn the_device_page_lists_the_maps_and_a_led_is_changed_and_returned() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let page = text(fixture.get("/ui/r/home/system/device", &operator).await?).await?;
        for shown in [
            en(keys::WEB_SYSTEM_DEVICE_TITLE),
            en(keys::WEB_SYSTEM_DEVICE_NOTE),
            "FN_1".to_owned(),
            "WifiToggle".to_owned(),
            "usb.synthetic_3".to_owned(),
        ] {
            assert!(page.contains(&shown), "misses {shown}");
        }
        assert!(
            !page.contains("hx-get=\"/ui/r/home/system/device/led?name=SYS\""),
            "a LED the router does not let the user change has no Edit"
        );

        let led = "/ui/r/home/system/device/led";
        let before = fixture.handle().request_log().len();
        let response = fixture
            .post(
                led,
                &operator,
                &form(&[("name", "FN_1"), ("value", "BackupWan")]),
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            sent(&fixture, before, "led"),
            ["system led FN_1 indicate BackupWan"]
        );
        let shown = text(fixture.get("/ui/r/home/system/device", &operator).await?).await?;
        assert!(shown.contains("BackupWan"), "the row shows the new control");

        let reset = format!("{led}/reset?name=FN_1");
        let first = fixture.handle().request_log().len();
        drop(fixture.post(&reset, &operator, "").await?);
        assert_eq!(
            sent(&fixture, first, "led"),
            ["no system led FN_1 indicate"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_handler_that_restarts_the_router_needs_the_destructive_permission() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let admin = fixture.login("admin").await?;
        let button = "/ui/r/home/system/device/button";
        let pairs = [("name", "FN1"), ("action", "hold"), ("value", "Reboot")];
        let before = fixture.handle().request_log().len();

        let refused = fixture.post(button, &operator, &form(&pairs)).await?;

        assert_eq!(
            refused.status(),
            StatusCode::FORBIDDEN,
            "an operator may not"
        );
        assert_eq!(
            sent(&fixture, before, "system button"),
            Vec::<String>::new()
        );
        let plain = [("name", "FN1"), ("action", "hold"), ("value", "WifiToggle")];
        let allowed = fixture.post(button, &operator, &form(&plain)).await?;
        assert_eq!(
            allowed.status(),
            StatusCode::OK,
            "a plain handler is a plain write"
        );
        drop(admin);
        Ok(())
    }

    #[tokio::test]
    async fn a_usb_change_asks_first_and_runs_after_the_confirmation() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let usb = "/ui/r/home/system/device/usb";
        let pairs = [("name", "usb.synthetic_3"), ("enabled", "on")];

        drop(asks_first(&fixture, &admin, (usb, &pairs)).await?);

        runs_in_timer(&fixture, &admin, (usb, &pairs), "router").await?;
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("system set usb.synthetic_3 1"),
            "the router has the setting"
        );
        Ok(())
    }

    /// The power row shows the mode the configuration holds, offers Reset only then, and
    /// tells a failed configuration read as a read failure.
    #[tokio::test]
    async fn the_power_row_shows_the_configured_mode() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let page = "/ui/r/home/system/device";
        let reset = "hx-get=\"/ui/r/home/system/device/power/reset";
        let before = text(fixture.get(page, &operator).await?).await?;
        assert!(before.contains(&en(keys::WEB_KIT_NOT_REPORTED)), "{before}");
        assert!(!before.contains(reset), "nothing configured to reset");

        let response = fixture
            .post(
                "/ui/r/home/system/device/power",
                &operator,
                &form(&[("value", "front")]),
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let after = text(fixture.get(page, &operator).await?).await?;
        assert!(
            after.contains(&en(keys::WEB_SYSTEM_DEVICE_POWER_FRONT)),
            "{after}"
        );
        assert!(!after.contains(&en(keys::WEB_KIT_NOT_REPORTED)), "{after}");
        assert!(after.contains(reset), "the configured mode can be reset");

        Ok(())
    }

    /// The part of `page` under the heading `id`.
    fn panel<'page>(page: &'page str, id: &str) -> &'page str {
        let under = page
            .split_once(&format!("aria-labelledby=\"{id}\""))
            .map_or("", |(_, rest)| rest);
        under
            .split_once("</section>")
            .map_or(under, |(body, _)| body)
    }

    /// Only the configuration download failing costs the power mode alone: the LED and
    /// button rows and their dialogs stay, the power panel and dialog say the failure.
    #[tokio::test]
    async fn a_failed_configuration_read_costs_the_power_mode_only() -> TestResult {
        let faults = FaultInjection::default().fail_read_matching("running-config.txt", 100);
        let fixture = Fixture::with_faults(faults).await?;
        let operator = fixture.login("operator").await?;
        let failed = en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")]);
        let page = text(fixture.get("/ui/r/home/system/device", &operator).await?).await?;
        let power = panel(&page, "device-power-title");
        assert!(power.contains(&failed), "{power}");
        assert!(!power.contains(&en(keys::WEB_KIT_NOT_REPORTED)), "{power}");
        for (id, row) in [
            ("device-leds-title", "FN_1"),
            ("device-buttons-title", "FN1"),
        ] {
            let table = panel(&page, id);
            assert!(table.contains(row), "{id}: {table}");
            assert!(!table.contains(&failed), "{id}: {table}");
        }
        for dialog in ["led?name=FN_1", "button?name=FN1&action=hold"] {
            let path = format!("/ui/r/home/system/device/{dialog}");
            let answer = text(fixture.get(&path, &operator).await?).await?;
            assert!(answer.contains("<form"), "{path}: {answer}");
        }
        let path = "/ui/r/home/system/device/power";
        let answer = text(fixture.get(path, &operator).await?).await?;
        assert!(answer.contains(&failed), "{answer}");
        assert!(!answer.contains("<form"), "{answer}");
        Ok(())
    }

    /// A failed read is told as a read failure, never as a router that reports nothing,
    /// and its dialog offers no form filled from nothing.
    #[tokio::test]
    async fn a_failed_read_is_not_shown_as_none_reported() -> TestResult {
        for (read, dialog, maps) in [
            ("show/led", "led?name=FN_1", true),
            (
                r#""rc":{"system":{"set""#,
                "usb?name=usb.synthetic_3",
                false,
            ),
        ] {
            let faults = FaultInjection::default().fail_read_matching(read, 100);
            let fixture = Fixture::with_faults(faults).await?;
            let operator = fixture.login("operator").await?;
            let failed = en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")]);
            let page = text(fixture.get("/ui/r/home/system/device", &operator).await?).await?;
            assert!(page.contains(&failed), "{read}: {page}");
            let power = panel(&page, "device-power-title");
            assert_eq!(power.contains(&failed), maps, "{read}: {power}");
            assert!(
                !page.contains(&en(keys::WEB_SYSTEM_DEVICE_NONE)),
                "{read}: {page}"
            );
            let path = format!("/ui/r/home/system/device/{dialog}");
            let answer = text(fixture.get(&path, &operator).await?).await?;
            assert!(answer.contains(&failed), "{path}: {answer}");
            assert!(!answer.contains("<form"), "{path} offers no form: {answer}");
        }
        Ok(())
    }
}
