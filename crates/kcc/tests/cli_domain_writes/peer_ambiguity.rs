//! A WireGuard peer key that the router lists twice is not removed by the CLI.

use core::error::Error;

use kcc_testkit::FaultInjection;
use serde_json::json;

use super::lab::Lab;

/// A WireGuard-shaped key made at run time: 43 characters of base64 and the padding, the last
/// character of the body chosen by `byte`.
fn key(byte: u8) -> String {
    format!(
        "{}{}=",
        "A".repeat(42),
        char::from(b'A'.saturating_add(byte))
    )
}

/// Todo 36: a router whose `interface` node lists the peer key twice makes the removal exit 4,
/// and the router is sent no write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_key_the_router_lists_twice_exits_four_and_sends_nothing()
-> Result<(), Box<dyn Error>> {
    let peer = key(1);
    let faults = FaultInjection::default().rc_override(
        "/interface/Wireguard7/wireguard/peer",
        json!([{"key": peer}, {"key": peer}]),
    );
    let lab = Lab::with_faults("", faults).await?;
    for line in [
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {peer}"),
    ] {
        assert!(lab.fake.configure(&line), "{line}");
    }
    let before = lab.fake.request_log().len();

    let run = lab.run(&[
        "--router",
        "lab-1",
        "vpn",
        "remove-wireguard-peer",
        "Wireguard7",
        "--public-key",
        &peer,
    ])?;

    assert_eq!(run.code, 4_i32, "{run:?}");
    let written: Vec<String> = lab
        .fake
        .request_log()
        .iter()
        .skip(before)
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect();
    assert!(written.is_empty(), "nothing sent: {written:?}");
    lab.shutdown().await?;
    Ok(())
}
