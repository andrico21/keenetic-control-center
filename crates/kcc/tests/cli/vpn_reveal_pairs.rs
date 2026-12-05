//! Each WireGuard key the administrator prints sits under its own connection and peer
//! (todo 40).
//!
//! Two connections with two peers each, whose public keys share 38 characters and whose keys
//! are all different, are read with `vpn list` and `interfaces list|show`: a key under
//! the wrong peer, or the keys of the first connection printed for the second, would be a
//! disclosure to the wrong target.

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
use serde_json::Value;

use super::support::{Env, Run, TestResult, router};
use crate::{
    placed::{assert_clients, assert_interface, assert_interfaces},
    planted::Planted,
};

/// The JSON of `run`.
fn document(run: &Run) -> TestResult<Value> {
    assert_eq!(run.code, 0_i32, "{run:?}");
    Ok(serde_json::from_str(&run.stdout)?)
}

/// Todo 40: the default administrator's `vpn list` and `interfaces list|show` print every key
/// under its own connection and peer.
///
/// `--json` places each private and preshared key at the member of its own connection and
/// peer for the VPN list, the interface list and `interfaces show` of each connection, the
/// second included; the text of `interfaces show` of the second connection and of `vpn
/// list` holds each key of the connections it names exactly once and no key of the one it
/// does not; no output holds the private key of the status answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_printed_key_sits_under_its_own_connection_and_peer() -> TestResult {
    let planted = Planted::new();
    let (shown, configured) = planted.answers()?;
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?;
    let (address, handle) = fake.serve(([127, 0, 0, 1], 0).into()).await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;
    let vpn = env.kcc(&["--json", "vpn", "list"])?;
    let list = env.kcc(&["--json", "interfaces", "list"])?;
    let mut singles = Vec::new();
    for connection in &planted.connections {
        singles.push(env.kcc(&["--json", "interfaces", "show", connection.name])?);
    }
    let [_first, second] = &planted.connections;
    let text = env.kcc(&["interfaces", "show", second.name])?;
    let vpn_text = env.kcc(&["vpn", "list"])?;
    handle.shutdown().await?;

    assert_clients(&document(&vpn)?, &planted, &[0, 1]);
    assert_interfaces(&document(&list)?, &planted, &[0, 1]);
    for (index, single) in singles.iter().enumerate() {
        assert_interface(&document(single)?, &planted, index);
    }
    for (what, run, listed) in [
        ("interfaces show", &text, &[1_usize][..]),
        ("vpn list", &vpn_text, &[0, 1]),
    ] {
        assert_eq!(run.code, 0_i32, "{what}: {run:?}");
        for (index, connection) in planted.connections.iter().enumerate() {
            let [first_peer, second_peer] = &connection.peers;
            for key in [
                &connection.private,
                &first_peer.preshared,
                &second_peer.preshared,
            ] {
                assert_eq!(
                    run.stdout.matches(key.as_str()).count(),
                    usize::from(listed.contains(&index)),
                    "{what}: copies of a key of {}",
                    connection.name
                );
            }
            assert!(
                !run.stdout.contains(&connection.status_private),
                "{what}: the status answer's private key of {}",
                connection.name
            );
        }
        assert!(!run.stderr.contains(&second.private), "{what}: stderr");
    }
    Ok(())
}
