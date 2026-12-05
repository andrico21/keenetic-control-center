//! The VPN connections through the process-level CLI surface on the answers a real router
//! gives.

use kcc_app::permissions::Permission;
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
use serde_json::{Value, json};

use super::{
    permission_gates::add_role,
    support::{Env, TestResult, router},
};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// Todo 32 and todo 37: `vpn list` prints each WireGuard peer's public key and the
/// router's own key whole.
///
/// Key-like values planted as the public key of a peer and of the router, in both answers,
/// appear on stdout, as text and with `--json`; the peers are keyed by their whole keys and
/// no fingerprint is printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_prints_the_public_keys_whole() -> TestResult {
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
            assert!(run.stdout.contains(key.as_str()), "stdout: {}", run.stdout);
        }
    }
    let document: Value = serde_json::from_str(&json_run.stdout)?;
    let tunnel = document
        .as_array()
        .into_iter()
        .flatten()
        .find(|client| client.get("id") == Some(&json!("Wireguard0")))
        .ok_or("Wireguard0 listed")?;
    let listed = tunnel
        .pointer("/wireguard/peers")
        .and_then(|peers| peers.get(&peer_key));
    assert_eq!(
        listed.and_then(|peer| peer.get("public-key")),
        Some(&json!(peer_key)),
        "{tunnel}"
    );
    assert_eq!(
        tunnel.pointer("/wireguard/public-key"),
        Some(&json!(router_key)),
        "{tunnel}"
    );
    assert_eq!(tunnel.pointer("/wireguard/fingerprint"), None, "{tunnel}");
    Ok(())
}

/// Stack review S1 and todo 37: `interfaces list` and `interfaces show` print the WireGuard
/// public keys whole and no secret-named member.
///
/// Key-like values planted as the public key of the router's own `wireguard` member and of
/// its peer are printed whole, as text and with `--json`; secret values under `private-key`,
/// `preshared-key`, `psk`, `secret`, `token` and `obfs-key` of both appear on neither stdout
/// nor stderr of either command, and read as `<redacted>`, for a role without `RevealSecrets`
/// (the one that holds it prints the WireGuard keys, see `vpn_reveal`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interfaces_print_the_public_keys_and_no_secret_named_member() -> TestResult {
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
    add_role(&env, "reader", &[Permission::Read])?;
    env.write_config(&format!(
        "[cli]\nrole = \"reader\"\n{}",
        router("lab-1", address, &password)
    ))?;

    let runs = [
        env.kcc(&["interfaces", "list"])?,
        env.kcc(&["--json", "interfaces", "list"])?,
        env.kcc(&["interfaces", "show", "Wireguard0"])?,
        env.kcc(&["--json", "interfaces", "show", "Wireguard0"])?,
    ];
    handle.shutdown().await?;

    for run in &runs {
        assert_eq!(run.code, 0_i32, "{run:?}");
        for value in &secrets {
            assert!(
                !run.stdout.contains(value.as_str()),
                "stdout: {}",
                run.stdout
            );
            assert!(!run.stderr.contains(value.as_str()), "stderr");
        }
        for key in [&peer_key, &router_key] {
            assert!(run.stdout.contains(key.as_str()), "stdout: {}", run.stdout);
        }
    }
    for run in [&runs[1], &runs[3]] {
        let document: Value = serde_json::from_str(&run.stdout)?;
        let tunnel = document.get("Wireguard0").unwrap_or(&document);
        for (pointer, expected) in [
            ("/wireguard/public-key", json!(router_key)),
            ("/wireguard/peer/0/public-key", json!(peer_key)),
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
