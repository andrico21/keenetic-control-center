//! The system option reads against the capture: caption, CDN, zRAM, accelerator, conntrack,
//! the operating mode, the LED and button maps, the USB settings and the port link groups.

use kcc_domain::{
    RouterCtx, interfaces,
    system::{self, caption, conntrack, indicators, performance, usb},
};

use crate::{capture::TestResult, decodes, decodes_shown};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_caption() -> TestResult {
    decodes_shown(
        &[("show-system-caption", "system/caption")],
        async |router: &RouterCtx| caption::read(router).await,
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_performance() -> TestResult {
    decodes_shown(
        &[("show-system-zram", "system/zram")],
        async |router: &RouterCtx| performance::read(router).await,
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_conntrack() -> TestResult {
    decodes_shown(
        &[("show-ip-conntrack-lockout", "ip/conntrack/lockout")],
        async |router: &RouterCtx| conntrack::read(router).await,
    )
    .await
}

/// The captured operating mode names the mode in effect.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_mode_names_the_active_mode() -> TestResult {
    decodes(async |router: &RouterCtx| -> Result<String, String> {
        let mode = system::read_system_mode(router)
            .await
            .map_err(|error| error.to_string())?;
        mode.active
            .ok_or_else(|| "the mode in effect is missing".to_owned())
    })
    .await
}

/// The captured LED and button maps have rows, controls and handlers.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_indicators() -> TestResult {
    decodes_shown(
        &[
            ("show-led-bindings", "led/bindings"),
            ("show-led-controls", "led/controls"),
            ("show-button-bindings", "button/bindings"),
            ("show-button-handlers", "button/handlers"),
        ],
        async |router: &RouterCtx| -> Result<usize, String> {
            let read = indicators::read(router)
                .await
                .map_err(|error| error.to_string())?;
            if read.leds.is_empty()
                || read.controls.is_empty()
                || read.buttons.is_empty()
                || read.handlers.is_empty()
            {
                return Err("a map of the capture decoded to no rows".to_owned());
            }
            Ok(read.leds.len())
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_usb_options() -> TestResult {
    decodes(async |router: &RouterCtx| usb::read(router).await).await
}

/// The Ethernet ports of the capture report whether they can join a link group.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_port_link_groups() -> TestResult {
    decodes(async |router: &RouterCtx| -> Result<usize, String> {
        let all = interfaces::read_interfaces(router)
            .await
            .map_err(|error| error.to_string())?;
        let capable = all
            .values()
            .filter(|row| row.kind.as_deref() == Some("Port"))
            .filter(|row| {
                row.extra
                    .get("link-group")
                    .and_then(|group| group.get("supported"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
            })
            .count();
        if capable > 0 {
            Ok(capable)
        } else {
            Err("no port reported a link group".to_owned())
        }
    })
    .await
}
