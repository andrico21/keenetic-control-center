//! The system option reads against the capture: caption, CDN, zRAM, accelerator, conntrack,
//! the operating mode, the LED and button maps, the USB settings and the port link groups.

use kcc_domain::{
    RouterCtx, interfaces,
    system::{self, backup, caption, conntrack, indicators, lockout, performance, usb},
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

/// The captured counters of the HTTP, SSH and Telnet policies decode; the FTP and VPN server
/// reads the router answered `not-found` for have none, and every service still lists.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_lockout_policies() -> TestResult {
    decodes_shown(
        &[
            ("show-ip-http-lockout-policy", "ip/http/lockout-policy"),
            ("show-ip-ssh-lockout-policy", "ip/ssh/lockout-policy"),
            ("show-ip-telnet-lockout-policy", "ip/telnet/lockout-policy"),
        ],
        async |router: &RouterCtx| -> Result<usize, String> {
            let rows = lockout::read(router)
                .await
                .map_err(|error| error.to_string())?;
            let counted = rows.iter().filter(|row| row.stats.is_some()).count();
            if rows.len() == lockout::Service::ALL.len() && counted == 3 {
                Ok(counted)
            } else {
                Err(format!(
                    "{} services listed, {counted} with counters",
                    rows.len()
                ))
            }
        },
    )
    .await
}

/// The captured backup status decodes to the password marker and the restore state.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_backup_status() -> TestResult {
    decodes_shown(
        &[("show-system-backup-status", "system/backup/status")],
        async |router: &RouterCtx| -> Result<backup::Status, String> {
            let status = backup::read(router)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "the catalog has no backup status read".to_owned())?;
            if status.password_set.is_some() && status.state.is_some() {
                Ok(status)
            } else {
                Err("the status lost a member".to_owned())
            }
        },
    )
    .await
}
