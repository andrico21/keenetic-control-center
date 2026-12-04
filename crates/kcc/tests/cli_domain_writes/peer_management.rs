//! A WireGuard peer removal on a router whose management path kcc cannot tell is a management
//! change: without `--yes` it exits 10 and sends nothing.

use core::error::Error;

use super::lab::Lab;

/// The parser lines the router of `lab` was sent, reads excluded.
fn written(lab: &Lab) -> Vec<String> {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// Todo 36 (MD8): `kcc vpn remove-wireguard-peer` needs `--yes` when the tunnel may carry the
/// management path.
///
/// Refused, it sends no write (it read the topology to classify the change); with `--yes` it
/// removes the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_removal_that_may_cut_the_management_path_needs_yes() -> Result<(), Box<dyn Error>> {
    let key = format!("{}{}=", "A".repeat(42), 'B');
    let lab = Lab::unreached().await?;
    for line in [
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {key}"),
    ] {
        assert!(lab.fake.configure(&line), "{line}");
    }

    let refused = lab.run(&[
        "--router",
        "lab-1",
        "vpn",
        "remove-wireguard-peer",
        "Wireguard7",
        "--public-key",
        &key,
    ])?;

    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert_eq!(
        written(&lab),
        Vec::<String>::new(),
        "no write after the refusal"
    );
    assert!(lab.fake.running_config_text().contains(&key));

    let confirmed = lab.run(&[
        "--yes",
        "--router",
        "lab-1",
        "vpn",
        "remove-wireguard-peer",
        "Wireguard7",
        "--public-key",
        &key,
    ])?;

    assert_eq!(confirmed.code, 0_i32, "{confirmed:?}");
    assert!(!lab.fake.running_config_text().contains(&key));
    lab.shutdown().await
}
