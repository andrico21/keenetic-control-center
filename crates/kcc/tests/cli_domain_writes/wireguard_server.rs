//! The WireGuard server commands: a listen port change needs `--yes` on both command paths, a
//! peer's routing mode maps to the default range, and the xDSL read is read only.

use core::error::Error;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::lab::Lab;

type TestResult = Result<(), Box<dyn Error>>;

/// The whole public key of the client peer, built at run time.
fn peer() -> String {
    format!("{}=", "A".repeat(43))
}

/// A lab with the bound server `Wireguard0` holding one peer, and the DSL line `Dsl0`.
async fn lab() -> Result<Lab, Box<dyn Error>> {
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture(
            "interface",
            json!({
                "Wireguard0": {"type": "Wireguard", "wireguard": {
                    "listen-port": 51_820_u16,
                    "peer": [{"public-key": peer(), "enabled": true}],
                }},
                "Dsl0": {"id": "Dsl0", "type": "Dsl"},
                "Bridge0": {"id": "Bridge0", "type": "Bridge", "link": "up", "state": "up",
                            "address": "127.0.0.1", "mask": "255.255.255.0"},
            }),
        )
        .rc_fixture(
            "/wireguard-server",
            json!({"interface": [{"interface": "Wireguard0"}]}),
        );
    let lab = Lab::with_builder("", builder).await?;
    for line in [
        "interface Wireguard0".to_owned(),
        "interface Wireguard0 wireguard listen-port 51820".to_owned(),
        format!("interface Wireguard0 wireguard peer {}", peer()),
    ] {
        assert!(lab.fake.configure(&line), "{line}");
    }
    Ok(lab)
}

/// The port of a bound server is changed only with `--yes`, whichever command asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_servers_port_needs_yes_on_both_commands() -> TestResult {
    let lab = lab().await?;
    for command in [
        ["vpn", "wireguard-listen-port", "Wireguard0", "51900"],
        ["vpn-server", "wireguard-listen-port", "Wireguard0", "51900"],
    ] {
        let unconfirmed = lab.run(&command)?;
        assert_eq!(unconfirmed.code, 10_i32, "{command:?}: {unconfirmed:?}");
        assert!(
            !lab.fake.running_config_text().contains("listen-port 51900"),
            "{command:?}"
        );
    }
    let mut confirmed = vec!["--yes"];
    confirmed.extend(["vpn-server", "wireguard-listen-port", "Wireguard0", "51900"]);
    drop(lab.json(&confirmed)?);
    assert!(lab.fake.running_config_text().contains("listen-port 51900"));
    lab.shutdown().await
}

/// The routing mode maps `all-traffic` to adding the default range and `local-and-custom` to
/// removing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_routing_mode_adds_and_removes_the_default_range() -> TestResult {
    let lab = lab().await?;
    let range = format!("peer {} allow-ips 0.0.0.0 0.0.0.0", peer());
    for (mode, present) in [("all-traffic", true), ("local-and-custom", false)] {
        drop(lab.json(&[
            "--yes",
            "vpn-server",
            "wireguard-peer-routing",
            "Wireguard0",
            &peer(),
            mode,
        ])?);
        assert_eq!(
            lab.fake.running_config_text().contains(&range),
            present,
            "{mode}"
        );
    }
    lab.shutdown().await
}

/// The xDSL read is a read: a listed DSL line answers, a bridge is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dsl_read_answers_for_a_dsl_line_only() -> TestResult {
    let lab = lab().await?;
    let shown = lab.json(&["interfaces", "dsl-stats", "Dsl0"])?;
    assert_eq!(shown.get("state"), Some(&json!("not_available")), "{shown}");
    let refused = lab.run(&["interfaces", "dsl-stats", "Bridge0"])?;
    assert_ne!(refused.code, 0_i32, "{refused:?}");
    lab.shutdown().await
}
