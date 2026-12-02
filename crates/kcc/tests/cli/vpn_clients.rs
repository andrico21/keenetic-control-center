//! The VPN connections through the process-level CLI surface on the answers a real router
//! gives.

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
use serde_json::{Value, json};

use super::support::{Env, TestResult, router};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// Todo 32: `vpn list` identifies each WireGuard peer and the router's key by a fingerprint.
///
/// Key-like values planted as the public key of a peer and of the router, in both answers,
/// appear on neither stdout nor stderr, as text or with `--json`; the peer lists its
/// fingerprint, the first 8 characters of its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_prints_a_fingerprint_and_no_public_key() -> TestResult {
    let (peer_key, router_key) = (
        format!("{}=", "+/v7".repeat(10)),
        format!("{}=", "+vr6".repeat(10)),
    );
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let mut configured = whole.get("interface").cloned().ok_or("interface node")?;
    for answer in [&mut shown, &mut configured] {
        if let Some(members) = answer
            .pointer_mut("/Wireguard0/wireguard")
            .and_then(Value::as_object_mut)
        {
            drop(members.insert("public-key".to_owned(), json!(router_key)));
        }
    }
    for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
        if let Some(peer) = answer
            .pointer_mut("/Wireguard0/wireguard/peer/0")
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert(member.to_owned(), json!(peer_key)));
        }
    }
    let (address, handle) = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let text = env.kcc(&["vpn", "list"])?;
    let json_run = env.kcc(&["--json", "vpn", "list"])?;
    handle.shutdown().await?;

    for run in [&text, &json_run] {
        assert_eq!(run.code, 0_i32, "{run:?}");
        for key in [&peer_key, &router_key] {
            assert!(!run.stdout.contains(key.as_str()), "stdout: {}", run.stdout);
            assert!(!run.stderr.contains(key.as_str()), "stderr");
        }
    }
    let document: Value = serde_json::from_str(&json_run.stdout)?;
    let tunnel = document
        .as_array()
        .into_iter()
        .flatten()
        .find(|client| client.get("id") == Some(&json!("Wireguard0")))
        .ok_or("Wireguard0 listed")?;
    assert_eq!(
        tunnel.pointer("/wireguard/peers/0/fingerprint"),
        Some(&json!("+/v7+/v7")),
        "{tunnel}"
    );
    assert_eq!(
        tunnel.pointer("/wireguard/fingerprint"),
        Some(&json!("+vr6+vr6")),
        "{tunnel}"
    );
    assert!(
        text.stdout.contains("+/v7+/v7"),
        "the text lists the fingerprint"
    );
    Ok(())
}

/// Stack review S1: `interfaces list` and `interfaces show` print no WireGuard key and no
/// secret-named member.
///
/// Key-like values planted as the public key of the router's own `wireguard` member and of
/// its peer, and secret values under `private-key`, `preshared-key`, `psk`, `secret`,
/// `token` and `obfs-key` of both, appear on neither stdout nor stderr of either command,
/// as text or with `--json`; the keys read as their fingerprints and the secret-named
/// members as `<redacted>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interfaces_print_no_key_and_no_secret_named_member() -> TestResult {
    let (peer_key, router_key) = (
        format!("{}=", "+/v7".repeat(10)),
        format!("{}=", "+vr6".repeat(10)),
    );
    let names = [
        "private-key",
        "preshared-key",
        "psk",
        "secret",
        "token",
        "obfs-key",
    ];
    let secrets: Vec<String> = names
        .iter()
        .map(|name| format!("PLANTED-{name}-VALUE"))
        .collect();
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    for (pointer, key) in [
        ("/Wireguard0/wireguard", &router_key),
        ("/Wireguard0/wireguard/peer/0", &peer_key),
    ] {
        let members = shown
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .ok_or("a holder of keys")?;
        drop(members.insert("public-key".to_owned(), json!(key)));
        for (name, secret) in names.iter().zip(&secrets) {
            drop(members.insert((*name).to_owned(), json!(secret)));
        }
    }
    let (address, handle) = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let runs = [
        env.kcc(&["interfaces", "list"])?,
        env.kcc(&["--json", "interfaces", "list"])?,
        env.kcc(&["interfaces", "show", "Wireguard0"])?,
        env.kcc(&["--json", "interfaces", "show", "Wireguard0"])?,
    ];
    handle.shutdown().await?;

    for run in &runs {
        assert_eq!(run.code, 0_i32, "{run:?}");
        for value in secrets.iter().chain([&peer_key, &router_key]) {
            assert!(
                !run.stdout.contains(value.as_str()),
                "stdout: {}",
                run.stdout
            );
            assert!(!run.stderr.contains(value.as_str()), "stderr");
        }
    }
    for run in [&runs[1], &runs[3]] {
        let document: Value = serde_json::from_str(&run.stdout)?;
        let tunnel = document.get("Wireguard0").unwrap_or(&document);
        for (pointer, expected) in [
            ("/wireguard/public-key", json!("+vr6+vr6")),
            ("/wireguard/peer/0/public-key", json!("+/v7+/v7")),
            ("/wireguard/private-key", json!("<redacted>")),
            ("/wireguard/peer/0/preshared-key", json!("<redacted>")),
        ] {
            assert_eq!(
                tunnel.pointer(pointer),
                Some(&expected),
                "{pointer}: {tunnel}"
            );
        }
    }
    Ok(())
}
