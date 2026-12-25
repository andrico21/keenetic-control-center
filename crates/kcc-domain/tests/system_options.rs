//! System options of the router: caption, CDN, zRAM, hardware accelerator, conntrack
//! limits and the operating mode, read in the shapes a real KN-1811 on 5.1.10 answers.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::fs;

use kcc_domain::system::{self, caption, conntrack, performance};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{PROFILES, TestResult, served};

/// The real-shape fixture of the capture item `name`.
fn captured(name: &str) -> TestResult<Value> {
    let text = fs::read_to_string(format!(
        "{}/../kcc-testkit/fixtures/KN-1811/real-5.1.10/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    ))?;
    Ok(serde_json::from_str(&text)?)
}

/// A real-shape fixture's JSON.
fn parsed(text: &str) -> TestResult<Value> {
    Ok(serde_json::from_str(text)?)
}

/// The real-shape `show system caption` fixture.
const CAPTION: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-system-caption.json");

/// The real-shape `show rc system caption` fixture.
const CAPTION_RC: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-system-caption.json");

/// The real-shape `show system zram` fixture.
const ZRAM: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-system-zram.json");

/// The real-shape `show rc ppe` fixture.
const PPE: &str = include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ppe.json");

/// The real-shape `show rc cloud webui cdn` fixture.
const CDN: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-cloud-webui-cdn.json");

/// The real-shape `show rc ip conntrack` fixture.
const CONNTRACK: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-conntrack.json");

/// The real-shape `show ip conntrack lockout` fixture.
const LOCKOUT: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-conntrack-lockout.json");

/// The real-shape `show system mode` fixture.
const MODE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-system-mode.json");

/// The members of a real-shape `show rc` fixture below its root `node`.
fn below(text: &str, node: &str) -> TestResult<Value> {
    parsed(text)?
        .get(node)
        .cloned()
        .ok_or_else(|| format!("the fixture has no {node}").into())
}

/// The captured caption decodes into its template and the caption the router shows.
#[tokio::test]
async fn the_captured_caption_decodes_with_its_template_and_shown_value() -> TestResult {
    let shown = parsed(CAPTION)?;
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| builder.show_fixture("system/caption", shown),
        "wb5-caption",
    )
    .await?;
    let answer = caption::read(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    assert_eq!(read.template.as_deref(), Some("hostname"));
    assert_eq!(read.value.as_deref(), Some("host-1"));
    Ok(())
}

/// Without the `show system caption` read (firmware before 5.1) the configured template of
/// `show rc system caption` is read.
#[tokio::test]
async fn the_caption_falls_back_to_the_configured_template() -> TestResult {
    let configured = below(CAPTION_RC, "system")?;
    let (router, handle) = served(
        Firmware::V4_3,
        |builder| builder.rc_fixture("/system", configured),
        "wb5-caption-rc",
    )
    .await?;
    let answer = caption::read(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    assert_eq!(read.template.as_deref(), Some("hostname"));
    assert_eq!(read.value, None);
    Ok(())
}

/// The captured performance options decode: the CDN mode, zRAM on and both engines.
#[tokio::test]
async fn the_captured_performance_options_decode() -> TestResult {
    let (cloud, system_node, ppe, zram) = (
        below(CDN, "cloud")?,
        below(&system_zram(), "system")?,
        below(PPE, "ppe")?,
        parsed(ZRAM)?,
    );
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| {
            builder
                .rc_fixture("/cloud", cloud)
                .rc_fixture("/system", system_node)
                .rc_fixture("/ppe", ppe)
                .show_fixture("system/zram", zram)
        },
        "wb5-performance",
    )
    .await?;
    let answer = performance::read(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    assert_eq!(read.cdn.as_deref(), Some("auto"));
    assert_eq!(read.zram.enabled, Some(true));
    assert_eq!(read.engines, ["hardware", "software"]);
    Ok(())
}

/// The captured `show rc system zram`: a configured zRAM is an empty object.
fn system_zram() -> String {
    json!({"system": {"zram": {}}}).to_string()
}

/// The captured conntrack limits and the lockout state decode on every firmware line.
#[tokio::test]
async fn the_captured_conntrack_limits_and_lockout_decode() -> TestResult {
    for firmware in PROFILES {
        let (limits, lockout) = (below(CONNTRACK, "ip")?, parsed(LOCKOUT)?);
        let (router, handle) = served(
            firmware,
            |builder| {
                builder
                    .rc_fixture("/ip", limits)
                    .show_fixture("ip/conntrack/lockout", lockout)
            },
            "wb5-conntrack",
        )
        .await?;
        let answer = conntrack::read(&router).await;
        handle.shutdown().await?;
        let read = answer?;

        assert_eq!(read.limits.max_entries, Some(0x4000), "{firmware}");
        assert_eq!(read.limits.lockout.disable, Some(false), "{firmware}");
        assert_eq!(read.limits.lockout.duration, Some(60), "{firmware}");
        assert_eq!(
            read.limits.lockout.threshold.public,
            Some(300),
            "{firmware}"
        );
        assert_eq!(read.limits.sweep.threshold, Some(8_192), "{firmware}");
        assert_eq!(
            read.lockout.and_then(|state| state.max_size),
            Some(0x4000),
            "{firmware}"
        );
    }
    Ok(())
}

/// The operating mode decodes into the mode in effect, the selected one and the hardware's
/// switch, which the old model (a `mode` member the router never sends) dropped.
#[tokio::test]
async fn the_captured_operating_mode_decodes() -> TestResult {
    let mode = parsed(MODE)?;
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| builder.show_fixture("system/mode", mode),
        "wb5-mode",
    )
    .await?;
    let answer = system::read_system_mode(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    assert_eq!(read.active.as_deref(), Some("router"));
    assert_eq!(read.selected.as_deref(), Some("router"));
    assert_eq!(read.supported.as_deref(), Some("router,extender"));
    assert_eq!(read.hw_controlled, Some(false));
    assert_eq!(read.hw_locked, Some(false));
    Ok(())
}

/// `mode` stays an output key: the mode in effect, the router's own `mode` when it sends
/// one, null when it sends neither.
#[tokio::test]
async fn the_operating_mode_keeps_its_mode_key() -> TestResult {
    for (answer, expected) in [
        (parsed(MODE)?, json!("router")),
        (json!({"mode": "extender"}), json!("extender")),
        (json!({}), Value::Null),
    ] {
        let (router, handle) = served(
            Firmware::V5_1,
            |builder| builder.show_fixture("system/mode", answer),
            "wb5-mode-key",
        )
        .await?;
        let read = system::read_system_mode(&router).await;
        handle.shutdown().await?;
        let shown = serde_json::to_value(read?)?;
        assert_eq!(shown.get("mode"), Some(&expected), "{shown}");
    }
    Ok(())
}

/// The maps and the power mode are read apart: a failed configuration download fails the
/// power mode alone, and the composed read says so with `power_read_failed`.
#[tokio::test]
async fn a_failed_configuration_read_fails_the_power_mode_only() -> TestResult {
    let (leds, buttons) = (
        captured("show-led-bindings")?,
        captured("show-button-bindings")?,
    );
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| {
            builder
                .show_fixture("led/bindings", leds)
                .show_fixture("button/bindings", buttons)
                .faults(FaultInjection::default().fail_read_matching("running-config", 100))
        },
        "wb5-indicators-fail-config",
    )
    .await?;
    let maps = system::indicators::maps(&router).await;
    let power = system::indicators::power(&router).await;
    let answer = system::indicators::read(&router).await;
    handle.shutdown().await?;

    assert!(power.is_err(), "{power:?}");
    assert_eq!(maps?.leds.first().map(|row| row.led.as_str()), Some("FN_1"));
    let read = answer?;
    assert_eq!(
        read.buttons.first().map(|row| row.button.as_str()),
        Some("FN1")
    );
    let shown = serde_json::to_value(&read)?;
    assert_eq!(shown.get("power"), Some(&Value::Null), "{shown}");
    assert_eq!(
        shown.get("power_read_failed"),
        Some(&json!(true)),
        "{shown}"
    );
    Ok(())
}
